//! Canonical, sequencer-signed public block for one provider collateral pool.
//!
//! The signature authenticates the sequencer's block decision. It does not
//! prove the sequencer was honest, prove Bitcoin collateral exists, or prevent
//! the sequencer from signing a conflicting block in another database.

use std::collections::BTreeSet;

use secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey, schnorr};
use sha2::{Digest, Sha256};

use crate::errors::ProtocolError;

pub const POOL_BLOCK_V1_TAG: &[u8; 16] = b"ABSL-POOLBLOCK/1";
pub const POOL_BLOCK_V1_HEADER_LEN: usize = 220;
pub const POOL_BLOCK_V1_ENTRY_LEN: usize = 82;
pub const POOL_BLOCK_V1_SIGNATURE_LEN: usize = 64;
pub const POOL_BLOCK_V1_MAX_ENTRIES: usize = 10_000;
const SIGN_DOMAIN: &[u8] = b"ABSL/POOLBLOCK/1/sign\0";
const HASH_DOMAIN: &[u8] = b"ABSL/POOLBLOCK/1/hash\0";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PoolBlockDecision {
    Accepted = 0,
    RejectedCapacity = 1,
    RejectedPerOrderLimit = 2,
    RejectedInvalidRequest = 3,
}

impl TryFrom<u8> for PoolBlockDecision {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Accepted),
            1 => Ok(Self::RejectedCapacity),
            2 => Ok(Self::RejectedPerOrderLimit),
            3 => Ok(Self::RejectedInvalidRequest),
            _ => Err(ProtocolError::InvalidPoolBlock),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoolBlockEntryV1 {
    /// Sequence assigned by the shared sequencer when the request entered the
    /// queue. Entries in the block must be in strictly increasing order.
    pub queue_sequence: u64,
    pub order_id: [u8; 32],
    pub sats_amount: u64,
    /// Commitment to the private order request; it must not reveal the refund
    /// destination or invoice data.
    pub request_commitment: [u8; 32],
    pub decision: PoolBlockDecision,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoolBlockV1 {
    pub chain_genesis_hash: [u8; 32],
    pub pool_id: [u8; 32],
    pub sequencer_key: [u8; 32],
    pub sequence: u64,
    pub previous_block_hash: [u8; 32],
    pub window_start: u64,
    pub committed_at: u64,
    /// Verified collateral less fee reserve, as used by this block's checks.
    pub net_base_sats: u64,
    /// Pool's configured aggregate exposure ceiling.
    pub aggregate_cap_sats: u64,
    pub active_exposure_before: u64,
    pub active_exposure_after: u64,
    pub available_after_sats: u64,
    pub unencumbered_after_sats: u64,
    pub entries: Vec<PoolBlockEntryV1>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedPoolBlockV1 {
    pub block: PoolBlockV1,
    pub signature: [u8; 64],
}

impl PoolBlockV1 {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.chain_genesis_hash == [0; 32]
            || self.pool_id == [0; 32]
            || self.previous_block_hash == [0; 32] && self.sequence != 1
            || self.sequence == 0
            || (self.sequence == 1 && self.active_exposure_before != 0)
            || self.aggregate_cap_sats > self.net_base_sats / 2
            || self.active_exposure_before > self.aggregate_cap_sats
            || self.active_exposure_after > self.aggregate_cap_sats
            || self.entries.len() > POOL_BLOCK_V1_MAX_ENTRIES
        {
            return Err(ProtocolError::InvalidPoolBlock);
        }
        XOnlyPublicKey::from_slice(&self.sequencer_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        if (self.sequence == 1) != (self.previous_block_hash == [0; 32])
            || self.committed_at < self.window_start
        {
            return Err(ProtocolError::InvalidPoolBlock);
        }

        let mut last_queue_sequence = 0;
        let mut order_ids = BTreeSet::new();
        let mut accepted_total = 0_u64;
        let mut running_exposure = self.active_exposure_before;
        for entry in &self.entries {
            if entry.queue_sequence == 0
                || entry.queue_sequence <= last_queue_sequence
                || entry.order_id == [0; 32]
                || entry.sats_amount == 0
                || entry.request_commitment == [0; 32]
                || !order_ids.insert(entry.order_id)
            {
                return Err(ProtocolError::InvalidPoolBlock);
            }
            last_queue_sequence = entry.queue_sequence;
            if entry.decision == PoolBlockDecision::Accepted {
                if entry.sats_amount > self.net_base_sats / 4
                    || running_exposure
                        .checked_add(entry.sats_amount)
                        .is_none_or(|after| after > self.aggregate_cap_sats)
                {
                    return Err(ProtocolError::InvalidPoolBlock);
                }
                running_exposure = running_exposure
                    .checked_add(entry.sats_amount)
                    .ok_or(ProtocolError::InvalidPoolBlock)?;
                accepted_total = accepted_total
                    .checked_add(entry.sats_amount)
                    .ok_or(ProtocolError::InvalidPoolBlock)?;
            }
        }
        if self.active_exposure_before.checked_add(accepted_total)
            != Some(self.active_exposure_after)
            || self.available_after_sats
                != self
                    .aggregate_cap_sats
                    .saturating_sub(self.active_exposure_after)
            || self.unencumbered_after_sats
                != self
                    .net_base_sats
                    .saturating_sub(self.active_exposure_after)
        {
            return Err(ProtocolError::InvalidPoolBlock);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        let mut bytes = Vec::with_capacity(
            POOL_BLOCK_V1_HEADER_LEN
                + self.entries.len() * POOL_BLOCK_V1_ENTRY_LEN
                + POOL_BLOCK_V1_SIGNATURE_LEN,
        );
        bytes.extend_from_slice(POOL_BLOCK_V1_TAG);
        bytes.extend_from_slice(&self.chain_genesis_hash);
        bytes.extend_from_slice(&self.pool_id);
        bytes.extend_from_slice(&self.sequencer_key);
        bytes.extend_from_slice(&self.sequence.to_be_bytes());
        bytes.extend_from_slice(&self.previous_block_hash);
        bytes.extend_from_slice(&self.window_start.to_be_bytes());
        bytes.extend_from_slice(&self.committed_at.to_be_bytes());
        bytes.extend_from_slice(&self.net_base_sats.to_be_bytes());
        bytes.extend_from_slice(&self.aggregate_cap_sats.to_be_bytes());
        bytes.extend_from_slice(&self.active_exposure_before.to_be_bytes());
        bytes.extend_from_slice(&self.active_exposure_after.to_be_bytes());
        bytes.extend_from_slice(&self.available_after_sats.to_be_bytes());
        bytes.extend_from_slice(&self.unencumbered_after_sats.to_be_bytes());
        bytes.extend_from_slice(&(self.entries.len() as u32).to_be_bytes());
        for entry in &self.entries {
            bytes.extend_from_slice(&entry.queue_sequence.to_be_bytes());
            bytes.extend_from_slice(&entry.order_id);
            bytes.extend_from_slice(&entry.sats_amount.to_be_bytes());
            bytes.extend_from_slice(&entry.request_commitment);
            bytes.push(entry.decision as u8);
            bytes.push(0); // Reserved; must be zero for canonical v1 encoding.
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() < POOL_BLOCK_V1_TAG.len() {
            return Err(ProtocolError::WrongLength);
        }
        if bytes[..16] != *POOL_BLOCK_V1_TAG {
            return Err(ProtocolError::UnsupportedVersion);
        }
        if bytes.len() < POOL_BLOCK_V1_HEADER_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let mut cursor = 16;
        let chain_genesis_hash = take::<32>(bytes, &mut cursor);
        let pool_id = take::<32>(bytes, &mut cursor);
        let sequencer_key = take::<32>(bytes, &mut cursor);
        let sequence = u64::from_be_bytes(take(bytes, &mut cursor));
        let previous_block_hash = take::<32>(bytes, &mut cursor);
        let window_start = u64::from_be_bytes(take(bytes, &mut cursor));
        let committed_at = u64::from_be_bytes(take(bytes, &mut cursor));
        let net_base_sats = u64::from_be_bytes(take(bytes, &mut cursor));
        let aggregate_cap_sats = u64::from_be_bytes(take(bytes, &mut cursor));
        let active_exposure_before = u64::from_be_bytes(take(bytes, &mut cursor));
        let active_exposure_after = u64::from_be_bytes(take(bytes, &mut cursor));
        let available_after_sats = u64::from_be_bytes(take(bytes, &mut cursor));
        let unencumbered_after_sats = u64::from_be_bytes(take(bytes, &mut cursor));
        let count = u32::from_be_bytes(take(bytes, &mut cursor)) as usize;
        if count > POOL_BLOCK_V1_MAX_ENTRIES
            || bytes.len() != POOL_BLOCK_V1_HEADER_LEN + count * POOL_BLOCK_V1_ENTRY_LEN
        {
            return Err(ProtocolError::WrongLength);
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let queue_sequence = u64::from_be_bytes(take(bytes, &mut cursor));
            let order_id = take::<32>(bytes, &mut cursor);
            let sats_amount = u64::from_be_bytes(take(bytes, &mut cursor));
            let request_commitment = take::<32>(bytes, &mut cursor);
            let decision = PoolBlockDecision::try_from(take::<1>(bytes, &mut cursor)[0])?;
            if take::<1>(bytes, &mut cursor)[0] != 0 {
                return Err(ProtocolError::InvalidPoolBlock);
            }
            entries.push(PoolBlockEntryV1 {
                queue_sequence,
                order_id,
                sats_amount,
                request_commitment,
                decision,
            });
        }
        let block = Self {
            chain_genesis_hash,
            pool_id,
            sequencer_key,
            sequence,
            previous_block_hash,
            window_start,
            committed_at,
            net_base_sats,
            aggregate_cap_sats,
            active_exposure_before,
            active_exposure_after,
            available_after_sats,
            unencumbered_after_sats,
            entries,
        };
        block.validate()?;
        Ok(block)
    }

    pub fn block_hash(&self) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(HASH_DOMAIN);
        hash.update(self.encode()?);
        Ok(hash.finalize().into())
    }

    pub fn verify_successor_of(&self, previous: &Self) -> Result<(), ProtocolError> {
        if self.chain_genesis_hash != previous.chain_genesis_hash
            || self.pool_id != previous.pool_id
            || self.sequencer_key != previous.sequencer_key
            || previous.sequence.checked_add(1) != Some(self.sequence)
            || previous.block_hash()? != self.previous_block_hash
            || self.net_base_sats != previous.net_base_sats
            || self.aggregate_cap_sats != previous.aggregate_cap_sats
            || self.window_start < previous.committed_at
        {
            return Err(ProtocolError::InvalidPoolBlock);
        }
        // The sequencer may lower active exposure between blocks only after
        // a valid lifecycle release event. Clients must replay the linked
        // lifecycle-event log before trusting a downward change.
        Ok(())
    }
}

impl SignedPoolBlockV1 {
    pub fn sign(block: PoolBlockV1, secret_key: &SecretKey) -> Result<Self, ProtocolError> {
        block.validate()?;
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, secret_key);
        if XOnlyPublicKey::from_keypair(&keypair).0.serialize() != block.sequencer_key {
            return Err(ProtocolError::InvalidXOnlyPublicKey);
        }
        let digest = signing_digest(&block)?;
        let signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(digest), &keypair)
            .serialize();
        Ok(Self { block, signature })
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        self.verify()?;
        let mut bytes = self.block.encode()?;
        bytes.extend_from_slice(&self.signature);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() < POOL_BLOCK_V1_HEADER_LEN + POOL_BLOCK_V1_SIGNATURE_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let record_len = bytes.len() - POOL_BLOCK_V1_SIGNATURE_LEN;
        let block = PoolBlockV1::decode(&bytes[..record_len])?;
        let signature = bytes[record_len..]
            .try_into()
            .map_err(|_| ProtocolError::WrongLength)?;
        let signed = Self { block, signature };
        signed.verify()?;
        Ok(signed)
    }

    pub fn verify(&self) -> Result<(), ProtocolError> {
        let secp = Secp256k1::verification_only();
        let key = XOnlyPublicKey::from_slice(&self.block.sequencer_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        let signature = schnorr::Signature::from_slice(&self.signature)
            .map_err(|_| ProtocolError::InvalidSchnorrSignature)?;
        secp.verify_schnorr(
            &signature,
            &Message::from_digest(signing_digest(&self.block)?),
            &key,
        )
        .map_err(|_| ProtocolError::InvalidSchnorrSignature)
    }
}

fn signing_digest(block: &PoolBlockV1) -> Result<[u8; 32], ProtocolError> {
    let mut hash = Sha256::new();
    hash.update(SIGN_DOMAIN);
    hash.update(block.encode()?);
    Ok(hash.finalize().into())
}

fn take<const N: usize>(bytes: &[u8], cursor: &mut usize) -> [u8; N] {
    let end = cursor.checked_add(N).expect("bounded fixed field length");
    let field = bytes
        .get(*cursor..end)
        .expect("block length is checked before fields are read");
    *cursor = end;
    field.try_into().expect("slice length is fixed by N")
}
