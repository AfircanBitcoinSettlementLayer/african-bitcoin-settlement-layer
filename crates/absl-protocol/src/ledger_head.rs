//! Draft ABSL-HEAD/1 sequencer-signed ledger head and its countersignature.
//!
//! A head is the sequencer's signed statement of where one pool's record
//! stands: how many blocks and order events it holds and the hash of the
//! last of each, and how many judge lists it has published with a commitment
//! to all of them. Blocks, events and judge lists are only ever added, so
//! every one of these counters can only grow.
//!
//! The pool's key holders each keep the latest head and countersign it. That
//! makes two things provable by anyone who holds the signatures:
//!
//! - the sequencer showed two records. Two heads signed by the same
//!   sequencer key for the same pool that cannot both be true are a fault,
//!   see [`heads_conflict`];
//! - the sequencer is hiding the newest entries. A record that does not
//!   contain a head a key holder countersigned is incomplete.
//!
//! What a head does not prove: that the record behind it is valid. That is
//! what replaying the record checks. A countersignature says only that the
//! key holder saw this head and that it did not contradict the one it held.

use secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey, schnorr};
use sha2::{Digest, Sha256};

use crate::errors::ProtocolError;

pub const LEDGER_HEAD_V1_TAG: &[u8; 16] = b"ABSL-HEAD/1\0\0\0\0\0";
pub const LEDGER_HEAD_V1_LEN: usize = 16 + 32 + 32 + 32 + 8 + 32 + 8 + 32 + 8 + 32 + 4 + 8;
pub const SIGNED_LEDGER_HEAD_V1_LEN: usize = LEDGER_HEAD_V1_LEN + 64;
const SIGN_DOMAIN: &[u8] = b"ABSL/HEAD/1/sign\0";
const COUNTERSIGN_DOMAIN: &[u8] = b"ABSL/HEAD/1/countersign\0";
const JUDGE_LISTS_DOMAIN: &[u8] = b"ABSL/HEAD/1/judge-lists\0";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LedgerHeadV1 {
    pub chain_genesis_hash: [u8; 32],
    pub pool_id: [u8; 32],
    pub sequencer_key: [u8; 32],
    /// Sequence of the pool's latest block; 0 before the first block.
    pub block_sequence: u64,
    /// Hash of that block. Before the first block, the value the first block
    /// will name as its previous hash.
    pub block_hash: [u8; 32],
    /// Number of order events appended so far.
    pub event_count: u64,
    /// Hash of the latest event; all zero when there is none.
    pub event_hash: [u8; 32],
    /// Number of judge lists published so far: one per appealed order and
    /// round that draws outside judges.
    pub judge_list_count: u64,
    /// Commitment to every one of those lists, see
    /// [`judge_lists_commitment`].
    pub judge_lists_commitment: [u8; 32],
    /// Bitcoin height the sequencer's nodes agreed on when it signed. A list
    /// in a head signed at height `h` existed before any block above `h`.
    pub chain_height: u32,
    /// Unix seconds.
    pub issued_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedLedgerHeadV1 {
    pub record: LedgerHeadV1,
    pub signature: [u8; 64],
}

/// One judge list as it is committed to: the order, the round and the keys
/// that could be drawn.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JudgeListV1 {
    pub order_id: [u8; 32],
    pub round: u8,
    pub candidates: Vec<[u8; 32]>,
}

/// Commitment to a pool's published judge lists. The lists are ordered by
/// order id and round and each list's keys are ordered, so the same lists
/// always give the same value whatever order they are passed in.
#[must_use]
pub fn judge_lists_commitment(lists: &[JudgeListV1]) -> [u8; 32] {
    let mut ordered: Vec<&JudgeListV1> = lists.iter().collect();
    ordered.sort_by_key(|list| (list.order_id, list.round));
    let mut hash = Sha256::new();
    hash.update(JUDGE_LISTS_DOMAIN);
    hash.update(
        u64::try_from(ordered.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    for list in ordered {
        let mut keys = list.candidates.clone();
        keys.sort_unstable();
        keys.dedup();
        hash.update(list.order_id);
        hash.update([list.round]);
        hash.update(u64::try_from(keys.len()).unwrap_or(u64::MAX).to_be_bytes());
        for key in keys {
            hash.update(key);
        }
    }
    hash.finalize().into()
}

impl LedgerHeadV1 {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.chain_genesis_hash == [0; 32]
            || self.pool_id == [0; 32]
            || self.issued_at == 0
            || (self.event_count == 0) != (self.event_hash == [0; 32])
        {
            return Err(ProtocolError::InvalidLedgerHead);
        }
        XOnlyPublicKey::from_slice(&self.sequencer_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; LEDGER_HEAD_V1_LEN], ProtocolError> {
        self.validate()?;
        let mut out = [0; LEDGER_HEAD_V1_LEN];
        out[..16].copy_from_slice(LEDGER_HEAD_V1_TAG);
        out[16..48].copy_from_slice(&self.chain_genesis_hash);
        out[48..80].copy_from_slice(&self.pool_id);
        out[80..112].copy_from_slice(&self.sequencer_key);
        out[112..120].copy_from_slice(&self.block_sequence.to_be_bytes());
        out[120..152].copy_from_slice(&self.block_hash);
        out[152..160].copy_from_slice(&self.event_count.to_be_bytes());
        out[160..192].copy_from_slice(&self.event_hash);
        out[192..200].copy_from_slice(&self.judge_list_count.to_be_bytes());
        out[200..232].copy_from_slice(&self.judge_lists_commitment);
        out[232..236].copy_from_slice(&self.chain_height.to_be_bytes());
        out[236..244].copy_from_slice(&self.issued_at.to_be_bytes());
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != LEDGER_HEAD_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        if &bytes[..16] != LEDGER_HEAD_V1_TAG {
            return Err(ProtocolError::InvalidLedgerHead);
        }
        let field = |start: usize| -> [u8; 32] {
            bytes[start..start + 32]
                .try_into()
                .expect("fixed-width fields are bounded by the checked record length")
        };
        let number = |start: usize| -> u64 {
            u64::from_be_bytes(
                bytes[start..start + 8]
                    .try_into()
                    .expect("fixed-width fields are bounded by the checked record length"),
            )
        };
        let record = Self {
            chain_genesis_hash: field(16),
            pool_id: field(48),
            sequencer_key: field(80),
            block_sequence: number(112),
            block_hash: field(120),
            event_count: number(152),
            event_hash: field(160),
            judge_list_count: number(192),
            judge_lists_commitment: field(200),
            chain_height: u32::from_be_bytes(
                bytes[232..236]
                    .try_into()
                    .expect("fixed-width fields are bounded by the checked record length"),
            ),
            issued_at: number(236),
        };
        record.validate()?;
        Ok(record)
    }

    fn sign_digest(&self) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(SIGN_DOMAIN);
        hash.update(self.encode()?);
        Ok(hash.finalize().into())
    }

    /// True when the two heads describe the same position in the record,
    /// whenever they were signed.
    #[must_use]
    pub fn same_position(&self, other: &Self) -> bool {
        self.block_sequence == other.block_sequence
            && self.block_hash == other.block_hash
            && self.event_count == other.event_count
            && self.event_hash == other.event_hash
            && self.judge_list_count == other.judge_list_count
            && self.judge_lists_commitment == other.judge_lists_commitment
    }
}

impl SignedLedgerHeadV1 {
    pub fn sign(record: LedgerHeadV1, sequencer_secret: &SecretKey) -> Result<Self, ProtocolError> {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, sequencer_secret);
        if XOnlyPublicKey::from_keypair(&keypair).0.serialize() != record.sequencer_key {
            return Err(ProtocolError::InvalidLedgerHead);
        }
        let signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(record.sign_digest()?), &keypair)
            .serialize();
        Ok(Self { record, signature })
    }

    pub fn verify(&self) -> Result<(), ProtocolError> {
        verify_schnorr(
            &self.record.sequencer_key,
            &self.record.sign_digest()?,
            &self.signature,
        )
    }

    pub fn encode(&self) -> Result<[u8; SIGNED_LEDGER_HEAD_V1_LEN], ProtocolError> {
        self.verify()?;
        let mut out = [0; SIGNED_LEDGER_HEAD_V1_LEN];
        out[..LEDGER_HEAD_V1_LEN].copy_from_slice(&self.record.encode()?);
        out[LEDGER_HEAD_V1_LEN..].copy_from_slice(&self.signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != SIGNED_LEDGER_HEAD_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let record = LedgerHeadV1::decode(&bytes[..LEDGER_HEAD_V1_LEN])?;
        let signature = bytes[LEDGER_HEAD_V1_LEN..]
            .try_into()
            .expect("checked fixed-width signature");
        let signed = Self { record, signature };
        signed.verify()?;
        Ok(signed)
    }

    /// Identifies this signed head: what a key holder countersigns.
    pub fn head_hash(&self) -> Result<[u8; 32], ProtocolError> {
        Ok(Sha256::digest(self.encode()?).into())
    }

    fn countersign_digest(&self, witness_key: &[u8; 32]) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(COUNTERSIGN_DOMAIN);
        hash.update(self.head_hash()?);
        hash.update(witness_key);
        Ok(hash.finalize().into())
    }

    /// A key holder's countersignature on this head, made with the operator
    /// key of its seat. Returns the key and the signature.
    pub fn countersign(
        &self,
        witness_secret: &SecretKey,
    ) -> Result<([u8; 32], [u8; 64]), ProtocolError> {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, witness_secret);
        let witness_key = XOnlyPublicKey::from_keypair(&keypair).0.serialize();
        if witness_key == self.record.sequencer_key {
            return Err(ProtocolError::InvalidLedgerHead);
        }
        let signature = secp
            .sign_schnorr_no_aux_rand(
                &Message::from_digest(self.countersign_digest(&witness_key)?),
                &keypair,
            )
            .serialize();
        Ok((witness_key, signature))
    }

    /// Check a countersignature. Whether the key is one of the pool's key
    /// holders is for the caller to check against the pool's seats.
    pub fn verify_countersignature(
        &self,
        witness_key: &[u8; 32],
        signature: &[u8; 64],
    ) -> Result<(), ProtocolError> {
        if *witness_key == self.record.sequencer_key {
            return Err(ProtocolError::InvalidLedgerHead);
        }
        verify_schnorr(
            witness_key,
            &self.countersign_digest(witness_key)?,
            signature,
        )
        .map_err(|_| ProtocolError::InvalidLedgerHead)
    }
}

fn verify_schnorr(
    key: &[u8; 32],
    digest: &[u8; 32],
    signature: &[u8; 64],
) -> Result<(), ProtocolError> {
    let secp = Secp256k1::verification_only();
    let key = XOnlyPublicKey::from_slice(key).map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
    let signature = schnorr::Signature::from_slice(signature)
        .map_err(|_| ProtocolError::InvalidSchnorrSignature)?;
    secp.verify_schnorr(&signature, &Message::from_digest(*digest), &key)
        .map_err(|_| ProtocolError::InvalidSchnorrSignature)
}

/// Why two heads cannot both be true.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeadConflict {
    /// The same block sequence with two different block hashes.
    TwoBlocksAtOneSequence,
    /// The same number of events with two different latest events.
    TwoEventsAtOnePosition,
    /// The same number of judge lists with two different sets of lists.
    TwoSetsOfJudgeLists,
    /// One head is ahead on one counter and behind on another. Counters only
    /// grow, so no single record was ever in both positions.
    CountersCrossed,
}

/// Decide whether two signed heads prove the sequencer showed two records.
///
/// Both heads must verify, and be signed by the same sequencer key for the
/// same pool on the same chain; otherwise there is nothing to compare and
/// the answer is `Ok(None)`. `Ok(Some(_))` is a proof of fault that needs
/// nothing but the two heads.
pub fn heads_conflict(
    first: &SignedLedgerHeadV1,
    second: &SignedLedgerHeadV1,
) -> Result<Option<HeadConflict>, ProtocolError> {
    first.verify()?;
    second.verify()?;
    let (a, b) = (&first.record, &second.record);
    if a.sequencer_key != b.sequencer_key
        || a.pool_id != b.pool_id
        || a.chain_genesis_hash != b.chain_genesis_hash
    {
        return Ok(None);
    }
    if a.block_sequence == b.block_sequence && a.block_hash != b.block_hash {
        return Ok(Some(HeadConflict::TwoBlocksAtOneSequence));
    }
    if a.event_count == b.event_count && a.event_hash != b.event_hash {
        return Ok(Some(HeadConflict::TwoEventsAtOnePosition));
    }
    if a.judge_list_count == b.judge_list_count
        && a.judge_lists_commitment != b.judge_lists_commitment
    {
        return Ok(Some(HeadConflict::TwoSetsOfJudgeLists));
    }
    let counters =
        |head: &LedgerHeadV1| [head.block_sequence, head.event_count, head.judge_list_count];
    let ahead = counters(a)
        .iter()
        .zip(counters(b))
        .any(|(mine, theirs)| *mine > theirs);
    let behind = counters(a)
        .iter()
        .zip(counters(b))
        .any(|(mine, theirs)| *mine < theirs);
    if ahead && behind {
        return Ok(Some(HeadConflict::CountersCrossed));
    }
    Ok(None)
}
