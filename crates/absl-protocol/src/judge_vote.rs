//! Draft ABSL-JVOTE/1 judge vote and ABSL-JDECISION/1 judging decision.
//!
//! `ABSL-JVOTE/1` is one judge's signed vote on one appealed order, in one
//! round of the judging draw. It proves that judge key chose that outcome for
//! that order and round. It does not prove the judge saw any evidence.
//!
//! `ABSL-JDECISION/1` is the sequencer's signed statement that enough judges
//! of one round voted for the same outcome. It commits to every vote cast in
//! that round, so anyone holding the votes can recount them. It is not a
//! Bitcoin spend authorization: a refund still needs the pool's key holders
//! to sign a transaction.

use secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey, schnorr};
use sha2::{Digest, Sha256};

use crate::errors::ProtocolError;

pub const JUDGE_VOTE_V1_TAG: &[u8; 16] = b"ABSL-JVOTE/1\0\0\0\0";
pub const JUDGE_VOTE_V1_LEN: usize = 16 + 32 * 3 + 1 + 32 + 1 + 32 + 8;
pub const SIGNED_JUDGE_VOTE_V1_LEN: usize = JUDGE_VOTE_V1_LEN + 64;
const VOTE_SIGN_DOMAIN: &[u8] = b"ABSL/JVOTE/1/sign\0";

pub const JUDGE_DECISION_V1_TAG: &[u8; 16] = b"ABSL-JDECISION/1";
pub const JUDGE_DECISION_V1_LEN: usize = 16 + 32 * 3 + 1 + 1 + 1 + 1 + 1 + 32 + 8 + 32;
pub const SIGNED_JUDGE_DECISION_V1_LEN: usize = JUDGE_DECISION_V1_LEN + 64;
const DECISION_SIGN_DOMAIN: &[u8] = b"ABSL/JDECISION/1/sign\0";
const VOTES_COMMITMENT_DOMAIN: &[u8] = b"ABSL/JDECISION/1/votes\0";

fn field(bytes: &[u8], start: usize) -> [u8; 32] {
    bytes[start..start + 32]
        .try_into()
        .expect("fixed-width fields are bounded by the checked record length")
}

fn number(bytes: &[u8], start: usize) -> u64 {
    u64::from_be_bytes(
        bytes[start..start + 8]
            .try_into()
            .expect("fixed-width fields are bounded by the checked record length"),
    )
}

fn digest(domain: &[u8], record: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(record);
    hash.finalize().into()
}

fn sign_as(
    expected_key: &[u8; 32],
    secret: &SecretKey,
    digest: [u8; 32],
    error: ProtocolError,
) -> Result<[u8; 64], ProtocolError> {
    let secp = Secp256k1::new();
    let keypair = Keypair::from_secret_key(&secp, secret);
    if XOnlyPublicKey::from_keypair(&keypair).0.serialize() != *expected_key {
        return Err(error);
    }
    Ok(secp
        .sign_schnorr_no_aux_rand(&Message::from_digest(digest), &keypair)
        .serialize())
}

fn verify_as(key: &[u8; 32], signature: &[u8; 64], digest: [u8; 32]) -> Result<(), ProtocolError> {
    let key = XOnlyPublicKey::from_slice(key).map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
    let signature = schnorr::Signature::from_slice(signature)
        .map_err(|_| ProtocolError::InvalidSchnorrSignature)?;
    Secp256k1::verification_only()
        .verify_schnorr(&signature, &Message::from_digest(digest), &key)
        .map_err(|_| ProtocolError::InvalidSchnorrSignature)
}

/// What a judge can decide. There are two outcomes and no partial one: a
/// refund is always the order's full sats principal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum JudgeOutcome {
    /// The payer is refunded the full principal. Wire code 1.
    Refund = 1,
    /// The payer is not refunded. Wire code 2.
    NoRefund = 2,
}

impl JudgeOutcome {
    fn from_wire(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Refund),
            2 => Some(Self::NoRefund),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JudgeVoteV1 {
    pub chain_genesis_hash: [u8; 32],
    pub pool_id: [u8; 32],
    pub order_id: [u8; 32],
    /// Round of the judging draw this vote belongs to (1 to 4).
    pub round: u8,
    /// The judge's x-only identity key: a registered payer's key for an
    /// outside judge, or a seat holder's operator key.
    pub judge_key: [u8; 32],
    pub outcome: JudgeOutcome,
    /// Commitment to the judge's written reasons. Not zero.
    pub reasons_commitment: [u8; 32],
    pub issued_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedJudgeVoteV1 {
    pub record: JudgeVoteV1,
    pub signature: [u8; 64],
}

impl JudgeVoteV1 {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.chain_genesis_hash == [0; 32]
            || self.pool_id == [0; 32]
            || self.order_id == [0; 32]
            || self.reasons_commitment == [0; 32]
            || self.issued_at == 0
            || !(1..=4).contains(&self.round)
        {
            return Err(ProtocolError::InvalidJudgeVote);
        }
        XOnlyPublicKey::from_slice(&self.judge_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; JUDGE_VOTE_V1_LEN], ProtocolError> {
        self.validate()?;
        let mut out = [0; JUDGE_VOTE_V1_LEN];
        out[..16].copy_from_slice(JUDGE_VOTE_V1_TAG);
        out[16..48].copy_from_slice(&self.chain_genesis_hash);
        out[48..80].copy_from_slice(&self.pool_id);
        out[80..112].copy_from_slice(&self.order_id);
        out[112] = self.round;
        out[113..145].copy_from_slice(&self.judge_key);
        out[145] = self.outcome as u8;
        out[146..178].copy_from_slice(&self.reasons_commitment);
        out[178..186].copy_from_slice(&self.issued_at.to_be_bytes());
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != JUDGE_VOTE_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        if &bytes[..16] != JUDGE_VOTE_V1_TAG {
            return Err(ProtocolError::InvalidJudgeVote);
        }
        let record = Self {
            chain_genesis_hash: field(bytes, 16),
            pool_id: field(bytes, 48),
            order_id: field(bytes, 80),
            round: bytes[112],
            judge_key: field(bytes, 113),
            outcome: JudgeOutcome::from_wire(bytes[145]).ok_or(ProtocolError::InvalidJudgeVote)?,
            reasons_commitment: field(bytes, 146),
            issued_at: number(bytes, 178),
        };
        record.validate()?;
        Ok(record)
    }
}

impl SignedJudgeVoteV1 {
    pub fn sign(record: JudgeVoteV1, judge_secret: &SecretKey) -> Result<Self, ProtocolError> {
        let bytes = record.encode()?;
        let signature = sign_as(
            &record.judge_key,
            judge_secret,
            digest(VOTE_SIGN_DOMAIN, &bytes),
            ProtocolError::InvalidJudgeVote,
        )?;
        Ok(Self { record, signature })
    }

    pub fn verify(&self) -> Result<(), ProtocolError> {
        verify_as(
            &self.record.judge_key,
            &self.signature,
            digest(VOTE_SIGN_DOMAIN, &self.record.encode()?),
        )
    }

    pub fn encode(&self) -> Result<[u8; SIGNED_JUDGE_VOTE_V1_LEN], ProtocolError> {
        let mut out = [0; SIGNED_JUDGE_VOTE_V1_LEN];
        out[..JUDGE_VOTE_V1_LEN].copy_from_slice(&self.record.encode()?);
        out[JUDGE_VOTE_V1_LEN..].copy_from_slice(&self.signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != SIGNED_JUDGE_VOTE_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let signed = Self {
            record: JudgeVoteV1::decode(&bytes[..JUDGE_VOTE_V1_LEN])?,
            signature: bytes[JUDGE_VOTE_V1_LEN..]
                .try_into()
                .expect("signature width is bounded by the checked record length"),
        };
        signed.verify()?;
        Ok(signed)
    }
}

/// Who was asked in the round that decided.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JudgingBody {
    /// Registered payers drawn from outside the pool. Wire code 1.
    OutsideJudges,
    /// The pool's own key holders. Wire code 2.
    KeyHolders,
    /// The key holders' second vote. A refund decided here binds every key
    /// holder to sign, whichever way it voted. Wire code 3.
    KeyHoldersSecondVote,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JudgeDecisionV1 {
    pub chain_genesis_hash: [u8; 32],
    pub pool_id: [u8; 32],
    pub order_id: [u8; 32],
    pub round: u8,
    pub body: JudgingBody,
    pub outcome: JudgeOutcome,
    /// Votes cast for `outcome` in this round.
    pub votes_for: u8,
    /// Judges asked in this round.
    pub panel_size: u8,
    /// See [`JudgeDecisionV1::votes_commitment_for`].
    pub votes_commitment: [u8; 32],
    pub decided_at: u64,
    pub sequencer_key: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedJudgeDecisionV1 {
    pub record: JudgeDecisionV1,
    pub signature: [u8; 64],
}

impl JudgeDecisionV1 {
    /// Commitment to every vote cast in the deciding round, dissent included:
    /// the signed votes sorted by judge key and hashed together.
    pub fn votes_commitment_for(votes: &[SignedJudgeVoteV1]) -> Result<[u8; 32], ProtocolError> {
        let mut sorted: Vec<&SignedJudgeVoteV1> = votes.iter().collect();
        sorted.sort_by_key(|vote| vote.record.judge_key);
        let mut hash = Sha256::new();
        hash.update(VOTES_COMMITMENT_DOMAIN);
        for vote in sorted {
            hash.update(vote.encode()?);
        }
        Ok(hash.finalize().into())
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        // A decision is a strict majority of the judges asked.
        if self.chain_genesis_hash == [0; 32]
            || self.pool_id == [0; 32]
            || self.order_id == [0; 32]
            || self.votes_commitment == [0; 32]
            || self.decided_at == 0
            || !(1..=4).contains(&self.round)
            || self.panel_size == 0
            || self.votes_for > self.panel_size
            || u16::from(self.votes_for) * 2 <= u16::from(self.panel_size)
        {
            return Err(ProtocolError::InvalidJudgeDecision);
        }
        XOnlyPublicKey::from_slice(&self.sequencer_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; JUDGE_DECISION_V1_LEN], ProtocolError> {
        self.validate()?;
        let mut out = [0; JUDGE_DECISION_V1_LEN];
        out[..16].copy_from_slice(JUDGE_DECISION_V1_TAG);
        out[16..48].copy_from_slice(&self.chain_genesis_hash);
        out[48..80].copy_from_slice(&self.pool_id);
        out[80..112].copy_from_slice(&self.order_id);
        out[112] = self.round;
        out[113] = match self.body {
            JudgingBody::OutsideJudges => 1,
            JudgingBody::KeyHolders => 2,
            JudgingBody::KeyHoldersSecondVote => 3,
        };
        out[114] = self.outcome as u8;
        out[115] = self.votes_for;
        out[116] = self.panel_size;
        out[117..149].copy_from_slice(&self.votes_commitment);
        out[149..157].copy_from_slice(&self.decided_at.to_be_bytes());
        out[157..189].copy_from_slice(&self.sequencer_key);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != JUDGE_DECISION_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        if &bytes[..16] != JUDGE_DECISION_V1_TAG {
            return Err(ProtocolError::InvalidJudgeDecision);
        }
        let record = Self {
            chain_genesis_hash: field(bytes, 16),
            pool_id: field(bytes, 48),
            order_id: field(bytes, 80),
            round: bytes[112],
            body: match bytes[113] {
                1 => JudgingBody::OutsideJudges,
                2 => JudgingBody::KeyHolders,
                3 => JudgingBody::KeyHoldersSecondVote,
                _ => return Err(ProtocolError::InvalidJudgeDecision),
            },
            outcome: JudgeOutcome::from_wire(bytes[114])
                .ok_or(ProtocolError::InvalidJudgeDecision)?,
            votes_for: bytes[115],
            panel_size: bytes[116],
            votes_commitment: field(bytes, 117),
            decided_at: number(bytes, 149),
            sequencer_key: field(bytes, 157),
        };
        record.validate()?;
        Ok(record)
    }
}

impl SignedJudgeDecisionV1 {
    pub fn sign(
        record: JudgeDecisionV1,
        sequencer_secret: &SecretKey,
    ) -> Result<Self, ProtocolError> {
        let bytes = record.encode()?;
        let signature = sign_as(
            &record.sequencer_key,
            sequencer_secret,
            digest(DECISION_SIGN_DOMAIN, &bytes),
            ProtocolError::InvalidJudgeDecision,
        )?;
        Ok(Self { record, signature })
    }

    pub fn verify(&self) -> Result<(), ProtocolError> {
        verify_as(
            &self.record.sequencer_key,
            &self.signature,
            digest(DECISION_SIGN_DOMAIN, &self.record.encode()?),
        )
    }

    pub fn encode(&self) -> Result<[u8; SIGNED_JUDGE_DECISION_V1_LEN], ProtocolError> {
        let mut out = [0; SIGNED_JUDGE_DECISION_V1_LEN];
        out[..JUDGE_DECISION_V1_LEN].copy_from_slice(&self.record.encode()?);
        out[JUDGE_DECISION_V1_LEN..].copy_from_slice(&self.signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != SIGNED_JUDGE_DECISION_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let signed = Self {
            record: JudgeDecisionV1::decode(&bytes[..JUDGE_DECISION_V1_LEN])?,
            signature: bytes[JUDGE_DECISION_V1_LEN..]
                .try_into()
                .expect("signature width is bounded by the checked record length"),
        };
        signed.verify()?;
        Ok(signed)
    }
}
