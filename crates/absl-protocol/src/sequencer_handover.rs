//! Draft ABSL-FAULT/1 and ABSL-HANDOVER/1: a sequencer caught cheating, and
//! the key holders moving a pool to a new sequencer key.
//!
//! **The fault.** Two heads signed by one sequencer key for one pool that
//! cannot both be true ([`heads_conflict`]) prove that the sequencer showed
//! two records. The proof needs nothing but the two heads, so anyone who
//! holds them can show it. From then on the key is frozen everywhere: no new
//! orders and no new pools go through it. What is already promised keeps
//! working, because it does not depend on the sequencer being honest: a
//! refund was signed by the provider in advance and needs only the key
//! holders, and an exit needs only the provider and the key holders.
//!
//! **The handover.** Once a pool has nothing open, each of its key holders
//! signs a handover naming the frozen key, the new sequencer key, the fault
//! and the last head it holds for the pool. When as many key holders as the
//! pool's collateral needs have signed the same handover, the new sequencer
//! takes the pool on. Nobody's coins move: the sequencer key is not in the
//! collateral's script.
//!
//! What a handover does not prove: that the new sequencer is honest. It is
//! watched the same way, by the heads the key holders keep.

use secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey, schnorr};
use sha2::{Digest, Sha256};

use crate::{
    errors::ProtocolError,
    ledger_head::{HeadConflict, SIGNED_LEDGER_HEAD_V1_LEN, SignedLedgerHeadV1, heads_conflict},
};

pub const SEQUENCER_FAULT_V1_TAG: &[u8; 16] = b"ABSL-FAULT/1\0\0\0\0";
pub const SEQUENCER_FAULT_V1_LEN: usize = 16 + 2 * SIGNED_LEDGER_HEAD_V1_LEN;

pub const SEQUENCER_HANDOVER_V1_TAG: &[u8; 16] = b"ABSL-HANDOVER/1\0";
pub const SEQUENCER_HANDOVER_V1_LEN: usize = 16 + 32 * 7 + 8;
pub const SIGNED_SEQUENCER_HANDOVER_V1_LEN: usize = SEQUENCER_HANDOVER_V1_LEN + 64;
const HANDOVER_SIGN_DOMAIN: &[u8] = b"ABSL/HANDOVER/1/sign\0";

/// Two heads one sequencer key signed that cannot both be true.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SequencerFaultV1 {
    pub first: SignedLedgerHeadV1,
    pub second: SignedLedgerHeadV1,
}

impl SequencerFaultV1 {
    /// Refused unless the two heads prove a fault.
    pub fn new(
        first: SignedLedgerHeadV1,
        second: SignedLedgerHeadV1,
    ) -> Result<Self, ProtocolError> {
        let fault = Self { first, second };
        fault.conflict()?;
        Ok(fault)
    }

    /// Why the two heads cannot both be true.
    pub fn conflict(&self) -> Result<HeadConflict, ProtocolError> {
        heads_conflict(&self.first, &self.second)
            .map_err(|_| ProtocolError::InvalidSequencerFault)?
            .ok_or(ProtocolError::InvalidSequencerFault)
    }

    /// The key that cheated.
    #[must_use]
    pub const fn sequencer_key(&self) -> [u8; 32] {
        self.first.record.sequencer_key
    }

    #[must_use]
    pub const fn chain_genesis_hash(&self) -> [u8; 32] {
        self.first.record.chain_genesis_hash
    }

    pub fn encode(&self) -> Result<[u8; SEQUENCER_FAULT_V1_LEN], ProtocolError> {
        self.conflict()?;
        let mut out = [0; SEQUENCER_FAULT_V1_LEN];
        out[..16].copy_from_slice(SEQUENCER_FAULT_V1_TAG);
        out[16..16 + SIGNED_LEDGER_HEAD_V1_LEN].copy_from_slice(&self.first.encode()?);
        out[16 + SIGNED_LEDGER_HEAD_V1_LEN..].copy_from_slice(&self.second.encode()?);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != SEQUENCER_FAULT_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        if &bytes[..16] != SEQUENCER_FAULT_V1_TAG {
            return Err(ProtocolError::InvalidSequencerFault);
        }
        Self::new(
            SignedLedgerHeadV1::decode(&bytes[16..16 + SIGNED_LEDGER_HEAD_V1_LEN])?,
            SignedLedgerHeadV1::decode(&bytes[16 + SIGNED_LEDGER_HEAD_V1_LEN..])?,
        )
    }

    /// Names this proof in a handover.
    pub fn fault_hash(&self) -> Result<[u8; 32], ProtocolError> {
        Ok(Sha256::digest(self.encode()?).into())
    }
}

/// One key holder's approval of a new sequencer key for one pool.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SequencerHandoverV1 {
    pub chain_genesis_hash: [u8; 32],
    pub pool_id: [u8; 32],
    /// The frozen key.
    pub old_sequencer_key: [u8; 32],
    pub new_sequencer_key: [u8; 32],
    /// [`SequencerFaultV1::fault_hash`] of the proof against the old key.
    pub fault_hash: [u8; 32],
    /// The last head of this pool the key holder holds, or zero when the
    /// pool has no record yet.
    pub last_head_hash: [u8; 32],
    /// The key holder's committee key on the pool's collateral. It signs.
    pub committee_key: [u8; 32],
    pub issued_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedSequencerHandoverV1 {
    pub record: SequencerHandoverV1,
    pub signature: [u8; 64],
}

impl SequencerHandoverV1 {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.chain_genesis_hash == [0; 32]
            || self.pool_id == [0; 32]
            || self.fault_hash == [0; 32]
            || self.old_sequencer_key == self.new_sequencer_key
            || self.issued_at == 0
        {
            return Err(ProtocolError::InvalidHandover);
        }
        for key in [
            self.old_sequencer_key,
            self.new_sequencer_key,
            self.committee_key,
        ] {
            XOnlyPublicKey::from_slice(&key).map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; SEQUENCER_HANDOVER_V1_LEN], ProtocolError> {
        self.validate()?;
        let mut out = [0; SEQUENCER_HANDOVER_V1_LEN];
        out[..16].copy_from_slice(SEQUENCER_HANDOVER_V1_TAG);
        for (index, field) in [
            self.chain_genesis_hash,
            self.pool_id,
            self.old_sequencer_key,
            self.new_sequencer_key,
            self.fault_hash,
            self.last_head_hash,
            self.committee_key,
        ]
        .iter()
        .enumerate()
        {
            out[16 + 32 * index..48 + 32 * index].copy_from_slice(field);
        }
        out[240..248].copy_from_slice(&self.issued_at.to_be_bytes());
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != SEQUENCER_HANDOVER_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        if &bytes[..16] != SEQUENCER_HANDOVER_V1_TAG {
            return Err(ProtocolError::InvalidHandover);
        }
        let field = |index: usize| -> [u8; 32] {
            bytes[16 + 32 * index..48 + 32 * index]
                .try_into()
                .expect("bounded by the checked record length")
        };
        let record = Self {
            chain_genesis_hash: field(0),
            pool_id: field(1),
            old_sequencer_key: field(2),
            new_sequencer_key: field(3),
            fault_hash: field(4),
            last_head_hash: field(5),
            committee_key: field(6),
            issued_at: u64::from_be_bytes(
                bytes[240..248]
                    .try_into()
                    .expect("bounded by the checked record length"),
            ),
        };
        record.validate()?;
        Ok(record)
    }

    fn sign_digest(&self) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(HANDOVER_SIGN_DOMAIN);
        hash.update(self.encode()?);
        Ok(hash.finalize().into())
    }

    /// Two approvals agree when they differ only in who signed and when.
    fn same_handover(&self, other: &Self) -> bool {
        self.chain_genesis_hash == other.chain_genesis_hash
            && self.pool_id == other.pool_id
            && self.old_sequencer_key == other.old_sequencer_key
            && self.new_sequencer_key == other.new_sequencer_key
            && self.fault_hash == other.fault_hash
            && self.last_head_hash == other.last_head_hash
    }
}

impl SignedSequencerHandoverV1 {
    pub fn sign(
        record: SequencerHandoverV1,
        committee_secret: &SecretKey,
    ) -> Result<Self, ProtocolError> {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, committee_secret);
        if XOnlyPublicKey::from_keypair(&keypair).0.serialize() != record.committee_key {
            return Err(ProtocolError::InvalidHandover);
        }
        let signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(record.sign_digest()?), &keypair)
            .serialize();
        Ok(Self { record, signature })
    }

    pub fn verify(&self) -> Result<(), ProtocolError> {
        let secp = Secp256k1::verification_only();
        let key = XOnlyPublicKey::from_slice(&self.record.committee_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        let signature = schnorr::Signature::from_slice(&self.signature)
            .map_err(|_| ProtocolError::InvalidSchnorrSignature)?;
        secp.verify_schnorr(
            &signature,
            &Message::from_digest(self.record.sign_digest()?),
            &key,
        )
        .map_err(|_| ProtocolError::InvalidSchnorrSignature)
    }

    pub fn encode(&self) -> Result<[u8; SIGNED_SEQUENCER_HANDOVER_V1_LEN], ProtocolError> {
        self.verify()?;
        let mut out = [0; SIGNED_SEQUENCER_HANDOVER_V1_LEN];
        out[..SEQUENCER_HANDOVER_V1_LEN].copy_from_slice(&self.record.encode()?);
        out[SEQUENCER_HANDOVER_V1_LEN..].copy_from_slice(&self.signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != SIGNED_SEQUENCER_HANDOVER_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let signed = Self {
            record: SequencerHandoverV1::decode(&bytes[..SEQUENCER_HANDOVER_V1_LEN])?,
            signature: bytes[SEQUENCER_HANDOVER_V1_LEN..]
                .try_into()
                .expect("checked fixed-width signature"),
        };
        signed.verify()?;
        Ok(signed)
    }
}

/// A handover that enough key holders approved.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApprovedHandover {
    pub pool_id: [u8; 32],
    pub old_sequencer_key: [u8; 32],
    pub new_sequencer_key: [u8; 32],
    pub fault_hash: [u8; 32],
    pub last_head_hash: [u8; 32],
    /// The committee keys that signed, in key order.
    pub approved_by: Vec<[u8; 32]>,
}

/// Check a set of approvals against the fault and the pool's key holders.
///
/// Every approval must verify and name the same pool, the same old and new
/// key, the same last head and this fault; the old key must be the one the
/// fault proves cheated, on the same chain. Only the pool's own committee
/// keys count, each once, and at least `threshold` of them must sign: as
/// many as the pool's collateral needs to spend.
pub fn approve_handover(
    fault: &SequencerFaultV1,
    approvals: &[SignedSequencerHandoverV1],
    pool_committee_keys: &[[u8; 32]],
    threshold: usize,
) -> Result<ApprovedHandover, ProtocolError> {
    fault.conflict()?;
    let fault_hash = fault.fault_hash()?;
    let first = approvals.first().ok_or(ProtocolError::InvalidHandover)?;
    let mut approved_by = Vec::new();
    for approval in approvals {
        approval.verify()?;
        let record = &approval.record;
        if !record.same_handover(&first.record)
            || record.fault_hash != fault_hash
            || record.old_sequencer_key != fault.sequencer_key()
            || record.chain_genesis_hash != fault.chain_genesis_hash()
            || !pool_committee_keys.contains(&record.committee_key)
            || approved_by.contains(&record.committee_key)
        {
            return Err(ProtocolError::InvalidHandover);
        }
        approved_by.push(record.committee_key);
    }
    if threshold == 0 || approved_by.len() < threshold {
        return Err(ProtocolError::InvalidHandover);
    }
    approved_by.sort_unstable();
    Ok(ApprovedHandover {
        pool_id: first.record.pool_id,
        old_sequencer_key: first.record.old_sequencer_key,
        new_sequencer_key: first.record.new_sequencer_key,
        fault_hash,
        last_head_hash: first.record.last_head_hash,
        approved_by,
    })
}
