//! Provider-signed exposure entries, optional checkpoints, and fork records.
//!
//! These formats support a provider-only append log. They do not prevent a
//! provider from maintaining an unseen conflicting database. Checkpoints are
//! optional and never gate invoice payment.

use secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey, schnorr};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

use crate::{errors::ProtocolError, reservation_record::SignedReservationV1};

pub const EXPOSURE_V1_TAG: &[u8; 15] = b"ABSL-EXPOSURE/1";
pub const EXPOSURE_V1_LEN: usize = 264;
pub const SIGNED_EXPOSURE_V1_LEN: usize = EXPOSURE_V1_LEN + 64;
const EXPOSURE_SIGN_DOMAIN: &[u8] = b"ABSL/EXPOSURE/1/sign\0";
const EXPOSURE_HASH_DOMAIN: &[u8] = b"ABSL/EXPOSURE/1/hash\0";

pub const CHECKPOINT_V1_TAG: &[u8; 17] = b"ABSL-CHECKPOINT/1";
pub const CHECKPOINT_V1_LEN: usize = 201;
pub const SIGNED_CHECKPOINT_V1_LEN: usize = CHECKPOINT_V1_LEN + 64;
const CHECKPOINT_SIGN_DOMAIN: &[u8] = b"ABSL/CHECKPOINT/1/sign\0";
const CHECKPOINT_HASH_DOMAIN: &[u8] = b"ABSL/CHECKPOINT/1/hash\0";

pub const FORK_RESOLUTION_V1_TAG: &[u8; 19] = b"ABSL-FORK-RESOLVE/1";
pub const FORK_RESOLUTION_V1_LEN: usize = 296;
const FORK_RESOLUTION_HASH_DOMAIN: &[u8] = b"ABSL/FORK-RESOLVE/1/hash\0";
const FORK_EVIDENCE_HASH_DOMAIN: &[u8] = b"ABSL/FORK-EVIDENCE/1/hash\0";
const OBLIGATION_LEAF_DOMAIN: &[u8] = b"ABSL/FORK-OBLIGATION/1/leaf\0";
const OBLIGATION_NODE_DOMAIN: &[u8] = b"ABSL/FORK-OBLIGATION/1/node\0";
const OBLIGATION_EMPTY_DOMAIN: &[u8] = b"ABSL/FORK-OBLIGATION/1/empty\0";

pub const FORK_EVIDENCE_V1_TAG: &[u8; 20] = b"ABSL-FORK-EVIDENCE/1";
pub const FORK_EVIDENCE_V1_LEN: usize = 20 + (SIGNED_EXPOSURE_V1_LEN * 2);

/// Exposure accounting actions. A dispute changes the order's dispute state,
/// but does not change its reserved principal; therefore it is not an exposure
/// arithmetic action in this record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ExposureAction {
    Reserve = 1,
    Release = 2,
    Restore = 3,
}

impl TryFrom<u8> for ExposureAction {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Reserve),
            2 => Ok(Self::Release),
            3 => Ok(Self::Restore),
            _ => Err(ProtocolError::InvalidRecordChain),
        }
    }
}

/// One provider-signed change to active insured exposure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExposureEntryV1 {
    pub chain_genesis_hash: [u8; 32],
    pub provider_key: [u8; 32],
    pub collateral_set_hash: [u8; 32],
    pub sequence: u64,
    pub previous_entry_hash: [u8; 32],
    pub action: ExposureAction,
    pub order_id: [u8; 32],
    pub terms_digest: [u8; 32],
    /// Hash of the canonical ABSL-RESERVE/1 record for this order.
    pub reservation_record_hash: [u8; 32],
    pub sats_amount: u64,
    pub active_exposure_after: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedExposureEntryV1 {
    pub record: ExposureEntryV1,
    pub signature: [u8; 64],
}

impl ExposureEntryV1 {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        for identifier in [
            &self.chain_genesis_hash,
            &self.collateral_set_hash,
            &self.order_id,
            &self.terms_digest,
            &self.reservation_record_hash,
        ] {
            if identifier.iter().all(|byte| *byte == 0) {
                return Err(ProtocolError::ZeroIdentifier);
            }
        }
        if self.sats_amount == 0 {
            return Err(ProtocolError::ZeroAmount);
        }
        XOnlyPublicKey::from_slice(&self.provider_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        let parent_is_zero = self.previous_entry_hash.iter().all(|byte| *byte == 0);
        if self.sequence == 0
            || (self.sequence == 1 && !parent_is_zero)
            || (self.sequence > 1 && parent_is_zero)
        {
            return Err(ProtocolError::InvalidRecordChain);
        }
        if self.sequence == 1
            && (self.action != ExposureAction::Reserve
                || self.active_exposure_after != self.sats_amount)
        {
            return Err(ProtocolError::InvalidRecordChain);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; EXPOSURE_V1_LEN], ProtocolError> {
        self.validate()?;
        let mut bytes = [0; EXPOSURE_V1_LEN];
        let mut cursor = 0;
        append(&mut bytes, &mut cursor, EXPOSURE_V1_TAG);
        append(&mut bytes, &mut cursor, &self.chain_genesis_hash);
        append(&mut bytes, &mut cursor, &self.provider_key);
        append(&mut bytes, &mut cursor, &self.collateral_set_hash);
        append(&mut bytes, &mut cursor, &self.sequence.to_be_bytes());
        append(&mut bytes, &mut cursor, &self.previous_entry_hash);
        append(&mut bytes, &mut cursor, &[self.action as u8]);
        append(&mut bytes, &mut cursor, &self.order_id);
        append(&mut bytes, &mut cursor, &self.terms_digest);
        append(&mut bytes, &mut cursor, &self.reservation_record_hash);
        append(&mut bytes, &mut cursor, &self.sats_amount.to_be_bytes());
        append(
            &mut bytes,
            &mut cursor,
            &self.active_exposure_after.to_be_bytes(),
        );
        debug_assert_eq!(cursor, EXPOSURE_V1_LEN);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != EXPOSURE_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let mut cursor = 0;
        if take::<15>(bytes, &mut cursor) != *EXPOSURE_V1_TAG {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let chain_genesis_hash = take(bytes, &mut cursor);
        let provider_key = take(bytes, &mut cursor);
        let collateral_set_hash = take(bytes, &mut cursor);
        let sequence = u64::from_be_bytes(take(bytes, &mut cursor));
        let previous_entry_hash = take(bytes, &mut cursor);
        let action = ExposureAction::try_from(bytes[cursor])?;
        cursor += 1;
        let record = Self {
            chain_genesis_hash,
            provider_key,
            collateral_set_hash,
            sequence,
            previous_entry_hash,
            action,
            order_id: take(bytes, &mut cursor),
            terms_digest: take(bytes, &mut cursor),
            reservation_record_hash: take(bytes, &mut cursor),
            sats_amount: u64::from_be_bytes(take(bytes, &mut cursor)),
            active_exposure_after: u64::from_be_bytes(take(bytes, &mut cursor)),
        };
        record.validate()?;
        Ok(record)
    }

    pub fn entry_hash(&self) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(EXPOSURE_HASH_DOMAIN);
        hash.update(self.encode()?);
        Ok(hash.finalize().into())
    }

    /// Validate the log's initial state. A log starts with an empty active
    /// exposure total, so its first entry must reserve exactly its own amount.
    pub fn validate_first_entry(&self) -> Result<(), ProtocolError> {
        self.validate()?;
        if self.sequence != 1
            || self.action != ExposureAction::Reserve
            || !self.previous_entry_hash.iter().all(|byte| *byte == 0)
            || self.active_exposure_after != self.sats_amount
        {
            return Err(ProtocolError::InvalidRecordChain);
        }
        Ok(())
    }

    pub fn verify_successor_of(&self, previous: &Self) -> Result<(), ProtocolError> {
        if self.chain_genesis_hash != previous.chain_genesis_hash
            || self.provider_key != previous.provider_key
            || self.collateral_set_hash != previous.collateral_set_hash
            || previous.sequence.checked_add(1) != Some(self.sequence)
            || previous.entry_hash()? != self.previous_entry_hash
        {
            return Err(ProtocolError::InvalidRecordChain);
        }
        let expected = match self.action {
            ExposureAction::Reserve | ExposureAction::Restore => {
                previous.active_exposure_after.checked_add(self.sats_amount)
            }
            ExposureAction::Release => previous.active_exposure_after.checked_sub(self.sats_amount),
        }
        .ok_or(ProtocolError::InvalidRecordChain)?;
        if expected != self.active_exposure_after {
            return Err(ProtocolError::InvalidRecordChain);
        }
        Ok(())
    }
}

impl SignedExposureEntryV1 {
    pub fn sign(record: ExposureEntryV1, secret_key: &SecretKey) -> Result<Self, ProtocolError> {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, secret_key);
        let (provider_key, _) = XOnlyPublicKey::from_keypair(&keypair);
        if record.provider_key != provider_key.serialize() {
            return Err(ProtocolError::InvalidXOnlyPublicKey);
        }
        let digest = signing_digest(EXPOSURE_SIGN_DOMAIN, &record.encode()?);
        let signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(digest), &keypair)
            .serialize();
        Ok(Self { record, signature })
    }

    pub fn verify(&self) -> Result<(), ProtocolError> {
        verify_signature(
            &self.record.provider_key,
            &self.signature,
            signing_digest(EXPOSURE_SIGN_DOMAIN, &self.record.encode()?),
        )
    }

    pub fn encode(&self) -> Result<[u8; SIGNED_EXPOSURE_V1_LEN], ProtocolError> {
        self.verify()?;
        let record = self.record.encode()?;
        let mut bytes = [0; SIGNED_EXPOSURE_V1_LEN];
        bytes[..EXPOSURE_V1_LEN].copy_from_slice(&record);
        bytes[EXPOSURE_V1_LEN..].copy_from_slice(&self.signature);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != SIGNED_EXPOSURE_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let record = ExposureEntryV1::decode(&bytes[..EXPOSURE_V1_LEN])?;
        let signature = bytes[EXPOSURE_V1_LEN..]
            .try_into()
            .expect("signature length is fixed after record length validation");
        let signed = Self { record, signature };
        signed.verify()?;
        Ok(signed)
    }

    pub fn verify_successor_of(&self, previous: &Self) -> Result<(), ProtocolError> {
        self.verify()?;
        previous.verify()?;
        self.record.verify_successor_of(&previous.record)
    }

    pub fn verify_first_entry(&self) -> Result<(), ProtocolError> {
        self.verify()?;
        self.record.validate_first_entry()
    }
}

/// Portable proof that the provider signed two different entries for the
/// same next log position. It proves equivocation only when both signatures
/// are presented; it cannot reveal an unseen branch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForkEvidenceV1 {
    pub first: SignedExposureEntryV1,
    pub second: SignedExposureEntryV1,
}

impl ForkEvidenceV1 {
    pub fn verify_equivocation(&self) -> Result<(), ProtocolError> {
        self.first.verify()?;
        self.second.verify()?;
        let a = &self.first.record;
        let b = &self.second.record;
        if a.chain_genesis_hash != b.chain_genesis_hash
            || a.provider_key != b.provider_key
            || a.collateral_set_hash != b.collateral_set_hash
            || a.sequence != b.sequence
            || a.previous_entry_hash != b.previous_entry_hash
            || a.entry_hash()? == b.entry_hash()?
        {
            return Err(ProtocolError::InvalidRecordChain);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; FORK_EVIDENCE_V1_LEN], ProtocolError> {
        self.verify_equivocation()?;
        let first_hash = self.first.record.entry_hash()?;
        let second_hash = self.second.record.entry_hash()?;
        let (first, second) = if first_hash < second_hash {
            (&self.first, &self.second)
        } else {
            (&self.second, &self.first)
        };
        let first_bytes = first.encode()?;
        let second_bytes = second.encode()?;
        let mut bytes = [0; FORK_EVIDENCE_V1_LEN];
        bytes[..20].copy_from_slice(FORK_EVIDENCE_V1_TAG);
        bytes[20..20 + SIGNED_EXPOSURE_V1_LEN].copy_from_slice(&first_bytes);
        bytes[20 + SIGNED_EXPOSURE_V1_LEN..].copy_from_slice(&second_bytes);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != FORK_EVIDENCE_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        if bytes[..20] != *FORK_EVIDENCE_V1_TAG {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let first = SignedExposureEntryV1::decode(&bytes[20..20 + SIGNED_EXPOSURE_V1_LEN])?;
        let second = SignedExposureEntryV1::decode(&bytes[20 + SIGNED_EXPOSURE_V1_LEN..])?;
        let evidence = Self { first, second };
        evidence.verify_equivocation()?;
        if evidence.first.record.entry_hash()? > evidence.second.record.entry_hash()? {
            return Err(ProtocolError::InvalidRecordChain);
        }
        Ok(evidence)
    }

    pub fn digest(&self) -> Result<[u8; 32], ProtocolError> {
        let encoded = self.encode()?;
        let mut hash = Sha256::new();
        hash.update(FORK_EVIDENCE_HASH_DOMAIN);
        hash.update(encoded);
        Ok(hash.finalize().into())
    }
}

/// Optional signed snapshot of the provider log. It is a consistency aid for
/// wallets and gossip, not an independent witness certificate or a payment gate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckpointV1 {
    pub chain_genesis_hash: [u8; 32],
    pub provider_key: [u8; 32],
    pub collateral_set_hash: [u8; 32],
    pub checkpoint_sequence: u64,
    pub exposure_sequence: u64,
    pub exposure_head_hash: [u8; 32],
    pub active_exposure: u64,
    pub previous_checkpoint_hash: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedCheckpointV1 {
    pub record: CheckpointV1,
    pub signature: [u8; 64],
}

impl CheckpointV1 {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        for identifier in [&self.chain_genesis_hash, &self.collateral_set_hash] {
            if identifier.iter().all(|byte| *byte == 0) {
                return Err(ProtocolError::ZeroIdentifier);
            }
        }
        XOnlyPublicKey::from_slice(&self.provider_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        let parent_is_zero = self.previous_checkpoint_hash.iter().all(|byte| *byte == 0);
        if self.checkpoint_sequence == 0
            || (self.checkpoint_sequence == 1 && !parent_is_zero)
            || (self.checkpoint_sequence > 1 && parent_is_zero)
            || self.exposure_sequence == 0
            || self.exposure_head_hash.iter().all(|byte| *byte == 0)
        {
            return Err(ProtocolError::InvalidRecordChain);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; CHECKPOINT_V1_LEN], ProtocolError> {
        self.validate()?;
        let mut bytes = [0; CHECKPOINT_V1_LEN];
        let mut cursor = 0;
        append(&mut bytes, &mut cursor, CHECKPOINT_V1_TAG);
        append(&mut bytes, &mut cursor, &self.chain_genesis_hash);
        append(&mut bytes, &mut cursor, &self.provider_key);
        append(&mut bytes, &mut cursor, &self.collateral_set_hash);
        append(
            &mut bytes,
            &mut cursor,
            &self.checkpoint_sequence.to_be_bytes(),
        );
        append(
            &mut bytes,
            &mut cursor,
            &self.exposure_sequence.to_be_bytes(),
        );
        append(&mut bytes, &mut cursor, &self.exposure_head_hash);
        append(&mut bytes, &mut cursor, &self.active_exposure.to_be_bytes());
        append(&mut bytes, &mut cursor, &self.previous_checkpoint_hash);
        debug_assert_eq!(cursor, CHECKPOINT_V1_LEN);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != CHECKPOINT_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let mut cursor = 0;
        if take::<17>(bytes, &mut cursor) != *CHECKPOINT_V1_TAG {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let record = Self {
            chain_genesis_hash: take(bytes, &mut cursor),
            provider_key: take(bytes, &mut cursor),
            collateral_set_hash: take(bytes, &mut cursor),
            checkpoint_sequence: u64::from_be_bytes(take(bytes, &mut cursor)),
            exposure_sequence: u64::from_be_bytes(take(bytes, &mut cursor)),
            exposure_head_hash: take(bytes, &mut cursor),
            active_exposure: u64::from_be_bytes(take(bytes, &mut cursor)),
            previous_checkpoint_hash: take(bytes, &mut cursor),
        };
        record.validate()?;
        Ok(record)
    }

    pub fn checkpoint_hash(&self) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(CHECKPOINT_HASH_DOMAIN);
        hash.update(self.encode()?);
        Ok(hash.finalize().into())
    }

    pub fn verify_successor_of(&self, previous: &Self) -> Result<(), ProtocolError> {
        if self.chain_genesis_hash != previous.chain_genesis_hash
            || self.provider_key != previous.provider_key
            || self.collateral_set_hash != previous.collateral_set_hash
            || previous.checkpoint_sequence.checked_add(1) != Some(self.checkpoint_sequence)
            || self.exposure_sequence < previous.exposure_sequence
            || self.previous_checkpoint_hash != previous.checkpoint_hash()?
        {
            return Err(ProtocolError::InvalidRecordChain);
        }
        Ok(())
    }

    pub fn matches_exposure_head(&self, head: &ExposureEntryV1) -> Result<(), ProtocolError> {
        if self.chain_genesis_hash != head.chain_genesis_hash
            || self.provider_key != head.provider_key
            || self.collateral_set_hash != head.collateral_set_hash
            || self.exposure_sequence != head.sequence
            || self.exposure_head_hash != head.entry_hash()?
            || self.active_exposure != head.active_exposure_after
        {
            return Err(ProtocolError::InvalidRecordChain);
        }
        Ok(())
    }
}

impl SignedCheckpointV1 {
    pub fn sign(record: CheckpointV1, secret_key: &SecretKey) -> Result<Self, ProtocolError> {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, secret_key);
        let (provider_key, _) = XOnlyPublicKey::from_keypair(&keypair);
        if record.provider_key != provider_key.serialize() {
            return Err(ProtocolError::InvalidXOnlyPublicKey);
        }
        let digest = signing_digest(CHECKPOINT_SIGN_DOMAIN, &record.encode()?);
        let signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(digest), &keypair)
            .serialize();
        Ok(Self { record, signature })
    }

    pub fn verify(&self) -> Result<(), ProtocolError> {
        verify_signature(
            &self.record.provider_key,
            &self.signature,
            signing_digest(CHECKPOINT_SIGN_DOMAIN, &self.record.encode()?),
        )
    }

    pub fn encode(&self) -> Result<[u8; SIGNED_CHECKPOINT_V1_LEN], ProtocolError> {
        self.verify()?;
        let record = self.record.encode()?;
        let mut bytes = [0; SIGNED_CHECKPOINT_V1_LEN];
        bytes[..CHECKPOINT_V1_LEN].copy_from_slice(&record);
        bytes[CHECKPOINT_V1_LEN..].copy_from_slice(&self.signature);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != SIGNED_CHECKPOINT_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let record = CheckpointV1::decode(&bytes[..CHECKPOINT_V1_LEN])?;
        let signature = bytes[CHECKPOINT_V1_LEN..]
            .try_into()
            .expect("signature length is fixed after record length validation");
        let signed = Self { record, signature };
        signed.verify()?;
        Ok(signed)
    }
}

/// Deterministic, non-authoritative summary of a fork reconciliation. The
/// resolver MUST independently validate both complete branches and compute
/// the union of active `(order_id, terms_digest)` obligations before creating
/// this record. This record alone never authorizes a payout or selects a branch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForkResolutionRecordV1 {
    pub chain_genesis_hash: [u8; 32],
    pub provider_key: [u8; 32],
    pub collateral_set_hash: [u8; 32],
    pub fork_sequence: u64,
    pub common_parent_hash: [u8; 32],
    pub branch_a_head_hash: [u8; 32],
    pub branch_b_head_hash: [u8; 32],
    pub fork_evidence_hash: [u8; 32],
    pub obligations_root: [u8; 32],
    pub obligation_count: u32,
    pub combined_active_exposure: u64,
    /// Defined disposition in v1: stop new insured orders for this collateral set.
    pub disposition: u8,
}

impl ForkResolutionRecordV1 {
    pub const STOP_NEW_INSURED_ORDERS: u8 = 1;

    fn from_evidence_and_union(
        evidence: &ForkEvidenceV1,
        obligations: &[ForkObligation],
    ) -> Result<Self, ProtocolError> {
        evidence.verify_equivocation()?;
        let a = &evidence.first.record;
        let b = &evidence.second.record;
        let a_hash = a.entry_hash()?;
        let b_hash = b.entry_hash()?;
        let (branch_a_head_hash, branch_b_head_hash) = if a_hash < b_hash {
            (a_hash, b_hash)
        } else {
            (b_hash, a_hash)
        };
        let (obligations_root, obligation_count, combined_active_exposure) =
            fork_obligations_summary(obligations)?;
        let record = Self {
            chain_genesis_hash: a.chain_genesis_hash,
            provider_key: a.provider_key,
            collateral_set_hash: a.collateral_set_hash,
            fork_sequence: a.sequence,
            common_parent_hash: a.previous_entry_hash,
            branch_a_head_hash,
            branch_b_head_hash,
            fork_evidence_hash: evidence.digest()?,
            obligations_root,
            obligation_count,
            combined_active_exposure,
            disposition: Self::STOP_NEW_INSURED_ORDERS,
        };
        record.validate()?;
        Ok(record)
    }

    /// Validate complete signed histories for both branches, derive each
    /// branch's live orders, form the conservative unique union, and generate
    /// the deterministic summary. Both histories must start at sequence 1 and
    /// share the exact prefix through the conflicted parent.
    pub fn from_branches(
        evidence: &ForkEvidenceV1,
        branch_a: &[SignedExposureEntryV1],
        branch_b: &[SignedExposureEntryV1],
        reservations: &[SignedReservationV1],
    ) -> Result<Self, ProtocolError> {
        evidence.verify_equivocation()?;
        validate_branch(branch_a)?;
        validate_branch(branch_b)?;
        let proof_a = &evidence.first.record;
        let proof_b = &evidence.second.record;
        if branch_a.is_empty() || branch_b.is_empty() {
            return Err(ProtocolError::InvalidRecordChain);
        }
        if branch_a
            .last()
            .expect("nonempty checked")
            .record
            .entry_hash()?
            != proof_a.entry_hash()?
            || branch_b
                .last()
                .expect("nonempty checked")
                .record
                .entry_hash()?
                != proof_b.entry_hash()?
        {
            return Err(ProtocolError::InvalidRecordChain);
        }
        let common_prefix_len =
            usize::try_from(proof_a.sequence - 1).map_err(|_| ProtocolError::InvalidRecordChain)?;
        if branch_a.len() != common_prefix_len + 1 || branch_b.len() != common_prefix_len + 1 {
            return Err(ProtocolError::InvalidRecordChain);
        }
        for index in 0..common_prefix_len {
            if branch_a[index].record.entry_hash()? != branch_b[index].record.entry_hash()? {
                return Err(ProtocolError::InvalidRecordChain);
            }
        }
        let live_a = active_obligations_from_branch(branch_a, reservations)?;
        let live_b = active_obligations_from_branch(branch_b, reservations)?;
        let mut union = live_a;
        union.extend(live_b);
        Self::from_evidence_and_union(evidence, &union)
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        for identifier in [
            &self.chain_genesis_hash,
            &self.collateral_set_hash,
            &self.branch_a_head_hash,
            &self.branch_b_head_hash,
            &self.fork_evidence_hash,
            &self.obligations_root,
        ] {
            if identifier.iter().all(|byte| *byte == 0) {
                return Err(ProtocolError::ZeroIdentifier);
            }
        }
        XOnlyPublicKey::from_slice(&self.provider_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        if self.fork_sequence == 0
            || self.branch_a_head_hash == self.branch_b_head_hash
            || self.disposition != Self::STOP_NEW_INSURED_ORDERS
            || (self.obligation_count == 0 && self.combined_active_exposure != 0)
            || (self.fork_sequence == 1 && !self.common_parent_hash.iter().all(|byte| *byte == 0))
            || (self.fork_sequence > 1 && self.common_parent_hash.iter().all(|byte| *byte == 0))
        {
            return Err(ProtocolError::InvalidRecordChain);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; FORK_RESOLUTION_V1_LEN], ProtocolError> {
        self.validate()?;
        let mut bytes = [0; FORK_RESOLUTION_V1_LEN];
        let mut cursor = 0;
        append(&mut bytes, &mut cursor, FORK_RESOLUTION_V1_TAG);
        append(&mut bytes, &mut cursor, &self.chain_genesis_hash);
        append(&mut bytes, &mut cursor, &self.provider_key);
        append(&mut bytes, &mut cursor, &self.collateral_set_hash);
        append(&mut bytes, &mut cursor, &self.fork_sequence.to_be_bytes());
        append(&mut bytes, &mut cursor, &self.common_parent_hash);
        append(&mut bytes, &mut cursor, &self.branch_a_head_hash);
        append(&mut bytes, &mut cursor, &self.branch_b_head_hash);
        append(&mut bytes, &mut cursor, &self.fork_evidence_hash);
        append(&mut bytes, &mut cursor, &self.obligations_root);
        append(
            &mut bytes,
            &mut cursor,
            &self.obligation_count.to_be_bytes(),
        );
        append(
            &mut bytes,
            &mut cursor,
            &self.combined_active_exposure.to_be_bytes(),
        );
        append(&mut bytes, &mut cursor, &[self.disposition]);
        debug_assert_eq!(cursor, FORK_RESOLUTION_V1_LEN);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != FORK_RESOLUTION_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let mut cursor = 0;
        if take::<19>(bytes, &mut cursor) != *FORK_RESOLUTION_V1_TAG {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let record = Self {
            chain_genesis_hash: take(bytes, &mut cursor),
            provider_key: take(bytes, &mut cursor),
            collateral_set_hash: take(bytes, &mut cursor),
            fork_sequence: u64::from_be_bytes(take(bytes, &mut cursor)),
            common_parent_hash: take(bytes, &mut cursor),
            branch_a_head_hash: take(bytes, &mut cursor),
            branch_b_head_hash: take(bytes, &mut cursor),
            fork_evidence_hash: take(bytes, &mut cursor),
            obligations_root: take(bytes, &mut cursor),
            obligation_count: u32::from_be_bytes(take(bytes, &mut cursor)),
            combined_active_exposure: u64::from_be_bytes(take(bytes, &mut cursor)),
            disposition: bytes[cursor],
        };
        record.validate()?;
        Ok(record)
    }

    pub fn digest(&self) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(FORK_RESOLUTION_HASH_DOMAIN);
        hash.update(self.encode()?);
        Ok(hash.finalize().into())
    }

    /// Recompute the summary against the supplied fork proof and independently
    /// derived active obligation union. This still does not authorize a payout.
    pub fn verify_against(
        &self,
        evidence: &ForkEvidenceV1,
        branch_a: &[SignedExposureEntryV1],
        branch_b: &[SignedExposureEntryV1],
        reservations: &[SignedReservationV1],
    ) -> Result<(), ProtocolError> {
        let expected = Self::from_branches(evidence, branch_a, branch_b, reservations)?;
        if &expected != self {
            return Err(ProtocolError::InvalidRecordChain);
        }
        Ok(())
    }
}

/// One live order included in a fork reconciliation union. Entries are sorted
/// by `(order_id, terms_digest)`; exact duplicates across branches count once.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForkObligation {
    pub order_id: [u8; 32],
    pub terms_digest: [u8; 32],
    pub sats_amount: u64,
}

/// Compute the deterministic unique-obligation Merkle root and exact total.
/// Duplicate keys with different amounts are rejected rather than guessed.
pub fn fork_obligations_summary(
    obligations: &[ForkObligation],
) -> Result<([u8; 32], u32, u64), ProtocolError> {
    let mut sorted = obligations.to_vec();
    sorted.sort_by_key(|item| (item.order_id, item.terms_digest));
    let mut unique: Vec<ForkObligation> = Vec::with_capacity(sorted.len());
    for item in sorted {
        if item.sats_amount == 0 {
            return Err(ProtocolError::ZeroAmount);
        }
        if item.order_id.iter().all(|byte| *byte == 0)
            || item.terms_digest.iter().all(|byte| *byte == 0)
        {
            return Err(ProtocolError::ZeroIdentifier);
        }
        if let Some(previous) = unique.last() {
            if previous.order_id == item.order_id && previous.terms_digest == item.terms_digest {
                if previous.sats_amount != item.sats_amount {
                    return Err(ProtocolError::InvalidRecordChain);
                }
                continue;
            }
        }
        unique.push(item);
    }
    let count = u32::try_from(unique.len()).map_err(|_| ProtocolError::InvalidRecordChain)?;
    let mut total = 0_u64;
    let mut level = Vec::with_capacity(unique.len());
    for item in &unique {
        total = total
            .checked_add(item.sats_amount)
            .ok_or(ProtocolError::InvalidRecordChain)?;
        let mut leaf = Sha256::new();
        leaf.update(OBLIGATION_LEAF_DOMAIN);
        leaf.update(item.order_id);
        leaf.update(item.terms_digest);
        leaf.update(item.sats_amount.to_be_bytes());
        level.push(<[u8; 32]>::from(leaf.finalize()));
    }
    if level.is_empty() {
        let mut hash = Sha256::new();
        hash.update(OBLIGATION_EMPTY_DOMAIN);
        return Ok((hash.finalize().into(), count, total));
    }
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let right = pair.get(1).unwrap_or(&pair[0]);
            let mut node = Sha256::new();
            node.update(OBLIGATION_NODE_DOMAIN);
            node.update(pair[0]);
            node.update(right);
            next.push(node.finalize().into());
        }
        level = next;
    }
    Ok((level[0], count, total))
}

/// Replay one complete signed branch and return the live obligations at its
/// head. Entry 1 starts empty; each next record must extend and arithmetically
/// match the previous record, and each entry must reference a provider-signed
/// reservation record with the same chain, provider, order, Terms, and amount.
/// This does not validate external release evidence.
pub fn active_obligations_from_branch(
    branch: &[SignedExposureEntryV1],
    reservations: &[SignedReservationV1],
) -> Result<Vec<ForkObligation>, ProtocolError> {
    let first = branch.first().ok_or(ProtocolError::InvalidRecordChain)?;
    first.verify_first_entry()?;
    let mut active: BTreeMap<([u8; 32], [u8; 32]), u64> = BTreeMap::new();
    active.insert(
        (first.record.order_id, first.record.terms_digest),
        first.record.sats_amount,
    );
    for pair in branch.windows(2) {
        let previous = &pair[0];
        let current = &pair[1];
        current.verify_successor_of(previous)?;
        let key = (current.record.order_id, current.record.terms_digest);
        match current.record.action {
            ExposureAction::Reserve | ExposureAction::Restore => {
                if active.insert(key, current.record.sats_amount).is_some() {
                    return Err(ProtocolError::InvalidRecordChain);
                }
            }
            ExposureAction::Release => {
                if active.remove(&key) != Some(current.record.sats_amount) {
                    return Err(ProtocolError::InvalidRecordChain);
                }
            }
        }
    }
    for entry in branch {
        let reservation = reservations
            .iter()
            .find(|candidate| {
                candidate.record.record_hash().ok() == Some(entry.record.reservation_record_hash)
            })
            .ok_or(ProtocolError::InvalidRecordChain)?;
        reservation.verify()?;
        if reservation.record.chain_genesis_hash != entry.record.chain_genesis_hash
            || reservation.record.provider_key != entry.record.provider_key
            || reservation.record.order_id != entry.record.order_id
            || reservation.record.terms_digest != entry.record.terms_digest
            || reservation.record.sats_amount != entry.record.sats_amount
        {
            return Err(ProtocolError::InvalidRecordChain);
        }
    }
    Ok(active
        .into_iter()
        .map(|((order_id, terms_digest), sats_amount)| ForkObligation {
            order_id,
            terms_digest,
            sats_amount,
        })
        .collect())
}

fn validate_branch(branch: &[SignedExposureEntryV1]) -> Result<(), ProtocolError> {
    let first = branch.first().ok_or(ProtocolError::InvalidRecordChain)?;
    first.verify_first_entry()?;
    for pair in branch.windows(2) {
        pair[1].verify_successor_of(&pair[0])?;
    }
    Ok(())
}

fn signing_digest(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(bytes);
    hash.finalize().into()
}

fn verify_signature(
    public_key: &[u8; 32],
    signature: &[u8; 64],
    digest: [u8; 32],
) -> Result<(), ProtocolError> {
    let public_key =
        XOnlyPublicKey::from_slice(public_key).map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
    let signature = schnorr::Signature::from_slice(signature)
        .map_err(|_| ProtocolError::InvalidSchnorrSignature)?;
    Secp256k1::verification_only()
        .verify_schnorr(&signature, &Message::from_digest(digest), &public_key)
        .map_err(|_| ProtocolError::InvalidSchnorrSignature)
}

fn append<const N: usize, const M: usize>(
    bytes: &mut [u8; N],
    cursor: &mut usize,
    value: &[u8; M],
) {
    bytes[*cursor..*cursor + M].copy_from_slice(value);
    *cursor += M;
}

fn take<const N: usize>(bytes: &[u8], cursor: &mut usize) -> [u8; N] {
    let value = bytes[*cursor..*cursor + N]
        .try_into()
        .expect("fixed-width fields are bounded by the checked record length");
    *cursor += N;
    value
}
