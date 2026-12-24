//! Draft ABSL-TAKEOVER/1: a standby sequencer takes a pool over from an
//! active one that went silent.
//!
//! A pool names its standby sequencers when it opens. Each copies the active
//! sequencer's public record while it runs. When the active one stops
//! answering, or stops running its block timer, a standby waits for the
//! pool's silence (ten minutes by default) and then asks the pool's key
//! holders to confirm. Each key holder's own watchdog checks the active
//! sequencer itself and signs only if it too has seen nothing from it for
//! that long, naming the last head it saw. When as many key holders as the
//! pool's collateral needs have signed the same takeover, the standby
//! carries the pool on.
//!
//! The key holders decide, not the standby: a standby whose own connection
//! failed cannot take a pool from a sequencer that is still running, and two
//! standbys cannot both take it, because a key holder signs one takeover per
//! pool. No coin moves: the sequencer key is not in the collateral's script.

use secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey, schnorr};
use sha2::{Digest, Sha256};

use crate::errors::ProtocolError;

/// How long a pool's active sequencer must be silent before a standby may
/// take over, unless the pool's operators agree another.
pub const DEFAULT_TAKEOVER_SILENCE_SECONDS: u64 = 10 * 60;

pub const SEQUENCER_TAKEOVER_V1_TAG: &[u8; 16] = b"ABSL-TAKEOVER/1\0";
pub const SEQUENCER_TAKEOVER_V1_LEN: usize = 16 + 32 * 6 + 8 * 3;
pub const SIGNED_SEQUENCER_TAKEOVER_V1_LEN: usize = SEQUENCER_TAKEOVER_V1_LEN + 64;
const TAKEOVER_SIGN_DOMAIN: &[u8] = b"ABSL/TAKEOVER/1/sign\0";

/// One key holder's confirmation that the active sequencer is silent and a
/// named standby may carry the pool on.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SequencerTakeoverV1 {
    pub chain_genesis_hash: [u8; 32],
    /// The pool's latest pool id as the key holder last saw it.
    pub pool_id: [u8; 32],
    /// The silent sequencer.
    pub old_sequencer_key: [u8; 32],
    /// The standby that takes over.
    pub new_sequencer_key: [u8; 32],
    /// The last head of the pool the key holder saw, or zero if it has none.
    pub last_head_hash: [u8; 32],
    /// The key holder's committee key on the pool's collateral. It signs.
    pub committee_key: [u8; 32],
    /// When the key holder last saw the active sequencer well.
    pub last_seen_alive_at: u64,
    /// The silence it waited for.
    pub silence_seconds: u64,
    pub issued_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedSequencerTakeoverV1 {
    pub record: SequencerTakeoverV1,
    pub signature: [u8; 64],
}

impl SequencerTakeoverV1 {
    /// The record must say the key holder waited out the silence it names.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.chain_genesis_hash == [0; 32]
            || self.pool_id == [0; 32]
            || self.old_sequencer_key == self.new_sequencer_key
            || self.last_seen_alive_at == 0
            || self.silence_seconds == 0
            || self.issued_at < self.last_seen_alive_at.saturating_add(self.silence_seconds)
        {
            return Err(ProtocolError::InvalidTakeover);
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

    pub fn encode(&self) -> Result<[u8; SEQUENCER_TAKEOVER_V1_LEN], ProtocolError> {
        self.validate()?;
        let mut out = [0; SEQUENCER_TAKEOVER_V1_LEN];
        out[..16].copy_from_slice(SEQUENCER_TAKEOVER_V1_TAG);
        for (index, field) in [
            self.chain_genesis_hash,
            self.pool_id,
            self.old_sequencer_key,
            self.new_sequencer_key,
            self.last_head_hash,
            self.committee_key,
        ]
        .iter()
        .enumerate()
        {
            out[16 + 32 * index..48 + 32 * index].copy_from_slice(field);
        }
        out[208..216].copy_from_slice(&self.last_seen_alive_at.to_be_bytes());
        out[216..224].copy_from_slice(&self.silence_seconds.to_be_bytes());
        out[224..232].copy_from_slice(&self.issued_at.to_be_bytes());
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != SEQUENCER_TAKEOVER_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        if &bytes[..16] != SEQUENCER_TAKEOVER_V1_TAG {
            return Err(ProtocolError::InvalidTakeover);
        }
        let field = |index: usize| -> [u8; 32] {
            bytes[16 + 32 * index..48 + 32 * index]
                .try_into()
                .expect("bounded by the checked record length")
        };
        let number = |at: usize| {
            u64::from_be_bytes(
                bytes[at..at + 8]
                    .try_into()
                    .expect("bounded by the checked record length"),
            )
        };
        let record = Self {
            chain_genesis_hash: field(0),
            pool_id: field(1),
            old_sequencer_key: field(2),
            new_sequencer_key: field(3),
            last_head_hash: field(4),
            committee_key: field(5),
            last_seen_alive_at: number(208),
            silence_seconds: number(216),
            issued_at: number(224),
        };
        record.validate()?;
        Ok(record)
    }

    fn sign_digest(&self) -> Result<[u8; 32], ProtocolError> {
        let mut hash = Sha256::new();
        hash.update(TAKEOVER_SIGN_DOMAIN);
        hash.update(self.encode()?);
        Ok(hash.finalize().into())
    }

    /// Two confirmations agree when they name the same pool, keys and head;
    /// each key holder saw the silence at its own times.
    fn same_takeover(&self, other: &Self) -> bool {
        self.chain_genesis_hash == other.chain_genesis_hash
            && self.pool_id == other.pool_id
            && self.old_sequencer_key == other.old_sequencer_key
            && self.new_sequencer_key == other.new_sequencer_key
            && self.last_head_hash == other.last_head_hash
    }
}

impl SignedSequencerTakeoverV1 {
    pub fn sign(
        record: SequencerTakeoverV1,
        committee_secret: &SecretKey,
    ) -> Result<Self, ProtocolError> {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, committee_secret);
        if XOnlyPublicKey::from_keypair(&keypair).0.serialize() != record.committee_key {
            return Err(ProtocolError::InvalidTakeover);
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

    pub fn encode(&self) -> Result<[u8; SIGNED_SEQUENCER_TAKEOVER_V1_LEN], ProtocolError> {
        self.verify()?;
        let mut out = [0; SIGNED_SEQUENCER_TAKEOVER_V1_LEN];
        out[..SEQUENCER_TAKEOVER_V1_LEN].copy_from_slice(&self.record.encode()?);
        out[SEQUENCER_TAKEOVER_V1_LEN..].copy_from_slice(&self.signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != SIGNED_SEQUENCER_TAKEOVER_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let signed = Self {
            record: SequencerTakeoverV1::decode(&bytes[..SEQUENCER_TAKEOVER_V1_LEN])?,
            signature: bytes[SEQUENCER_TAKEOVER_V1_LEN..]
                .try_into()
                .expect("checked fixed-width signature"),
        };
        signed.verify()?;
        Ok(signed)
    }
}

/// A takeover that enough key holders confirmed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApprovedTakeover {
    pub pool_id: [u8; 32],
    pub old_sequencer_key: [u8; 32],
    pub new_sequencer_key: [u8; 32],
    pub last_head_hash: [u8; 32],
    /// The committee keys that signed, in key order.
    pub approved_by: Vec<[u8; 32]>,
}

/// Check a set of confirmations against the pool's key holders and
/// standbys.
///
/// Every confirmation must verify and name the same pool, old key, new key
/// and last head; each must have waited at least `min_silence_seconds`; the
/// new key must be one of the pool's standbys. Only the pool's own committee
/// keys count, each once, and at least `threshold` of them must sign.
pub fn approve_takeover(
    confirmations: &[SignedSequencerTakeoverV1],
    pool_committee_keys: &[[u8; 32]],
    threshold: usize,
    standby_keys: &[[u8; 32]],
    min_silence_seconds: u64,
) -> Result<ApprovedTakeover, ProtocolError> {
    let first = confirmations
        .first()
        .ok_or(ProtocolError::InvalidTakeover)?;
    let mut approved_by = Vec::new();
    for confirmation in confirmations {
        confirmation.verify()?;
        let record = &confirmation.record;
        if !record.same_takeover(&first.record)
            || record.silence_seconds < min_silence_seconds
            || !pool_committee_keys.contains(&record.committee_key)
            || approved_by.contains(&record.committee_key)
        {
            return Err(ProtocolError::InvalidTakeover);
        }
        approved_by.push(record.committee_key);
    }
    if threshold == 0
        || approved_by.len() < threshold
        || !standby_keys.contains(&first.record.new_sequencer_key)
    {
        return Err(ProtocolError::InvalidTakeover);
    }
    approved_by.sort_unstable();
    Ok(ApprovedTakeover {
        pool_id: first.record.pool_id,
        old_sequencer_key: first.record.old_sequencer_key,
        new_sequencer_key: first.record.new_sequencer_key,
        last_head_hash: first.record.last_head_hash,
        approved_by,
    })
}

/// Domain of a standby's request to read a pool's open orders.
pub const CARRY_READ_V1_TAG: &[u8; 16] = b"ABSL-CARRYREAD/1";

/// How long a standby's signed read request stays good.
pub const CARRY_READ_VALID_SECONDS: u64 = 300;

fn carry_read_digest(pool_id: &[u8; 32], issued_at: u64) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(CARRY_READ_V1_TAG);
    hash.update(pool_id);
    hash.update(issued_at.to_be_bytes());
    hash.finalize().into()
}

/// A standby signs its request to copy a pool's open orders, so that only
/// the pool's own standbys get them.
///
/// # Errors
/// None in practice; kept for the signing API's shape.
pub fn sign_carry_read(
    pool_id: &[u8; 32],
    issued_at: u64,
    standby_secret: &SecretKey,
) -> Result<[u8; 64], ProtocolError> {
    let secp = Secp256k1::new();
    let keypair = Keypair::from_secret_key(&secp, standby_secret);
    Ok(secp
        .sign_schnorr_no_aux_rand(
            &Message::from_digest(carry_read_digest(pool_id, issued_at)),
            &keypair,
        )
        .serialize())
}

/// Whether `signature` is `standby_key`'s request to read `pool_id`, made
/// at `issued_at`, and still good at `now`.
#[must_use]
pub fn verify_carry_read(
    pool_id: &[u8; 32],
    issued_at: u64,
    standby_key: &[u8; 32],
    signature: &[u8; 64],
    now: u64,
) -> bool {
    if now.abs_diff(issued_at) > CARRY_READ_VALID_SECONDS {
        return false;
    }
    let (Ok(key), Ok(signature)) = (
        XOnlyPublicKey::from_slice(standby_key),
        schnorr::Signature::from_slice(signature),
    ) else {
        return false;
    };
    Secp256k1::verification_only()
        .verify_schnorr(
            &signature,
            &Message::from_digest(carry_read_digest(pool_id, issued_at)),
            &key,
        )
        .is_ok()
}
