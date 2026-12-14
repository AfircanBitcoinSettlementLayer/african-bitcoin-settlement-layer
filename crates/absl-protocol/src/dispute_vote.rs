//! Canonical signed commit/reveal ballots for Block 5 panel voting.
//!
//! These records prove what a key committed and revealed. They do not prove
//! that the key was eligible; eligibility and the panel commitment must be
//! checked against the case's frozen roster by the adjudication service.

use secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey, schnorr};
use sha2::{Digest, Sha256};

use crate::errors::ProtocolError;

pub const DISPUTE_VOTE_COMMIT_V1_TAG: &[u8; 16] = b"ABSL-DVCMT/1\0\0\0\0";
pub const DISPUTE_VOTE_REVEAL_V1_TAG: &[u8; 16] = b"ABSL-DVRVL/1\0\0\0\0";
pub const DISPUTE_VOTE_COMMIT_V1_LEN: usize = 305;
pub const DISPUTE_VOTE_REVEAL_V1_LEN: usize = 310;

const COMMIT_DOMAIN: &[u8] = b"ABSL/DVCMT/1/sign\0";
const REVEAL_DOMAIN: &[u8] = b"ABSL/DVRVL/1/sign\0";
const BALLOT_DOMAIN: &[u8] = b"ABSL/DVBALLOT/1/hash\0";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum DisputeVoteOutcome {
    Default = 1,
    Dismiss = 2,
    Cure = 3,
    Frivolous = 4,
}

impl TryFrom<u8> for DisputeVoteOutcome {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Default),
            2 => Ok(Self::Dismiss),
            3 => Ok(Self::Cure),
            4 => Ok(Self::Frivolous),
            _ => Err(ProtocolError::InvalidDisputeRecord),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DisputeVoteCommitV1 {
    pub chain_genesis_hash: [u8; 32],
    pub pool_id: [u8; 32],
    pub case_id: [u8; 32],
    pub order_id: [u8; 32],
    pub panel_commitment: [u8; 32],
    pub round: u8,
    pub voter_key: [u8; 32],
    pub ballot_commitment: [u8; 32],
    pub signature: [u8; 64],
}

impl DisputeVoteCommitV1 {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        chain_genesis_hash: [u8; 32],
        pool_id: [u8; 32],
        case_id: [u8; 32],
        order_id: [u8; 32],
        panel_commitment: [u8; 32],
        round: u8,
        ballot_commitment: [u8; 32],
        secret_key: &SecretKey,
    ) -> Result<Self, ProtocolError> {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, secret_key);
        let mut record = Self {
            chain_genesis_hash,
            pool_id,
            case_id,
            order_id,
            panel_commitment,
            round,
            voter_key: XOnlyPublicKey::from_keypair(&keypair).0.serialize(),
            ballot_commitment,
            signature: [0; 64],
        };
        record.validate_fields()?;
        record.signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(record.signing_digest()), &keypair)
            .serialize();
        Ok(record)
    }

    pub fn encode(&self) -> Result<[u8; DISPUTE_VOTE_COMMIT_V1_LEN], ProtocolError> {
        self.verify()?;
        let mut out = [0; DISPUTE_VOTE_COMMIT_V1_LEN];
        let mut bytes = Vec::with_capacity(out.len());
        bytes.extend_from_slice(DISPUTE_VOTE_COMMIT_V1_TAG);
        bytes.extend_from_slice(&self.chain_genesis_hash);
        bytes.extend_from_slice(&self.pool_id);
        bytes.extend_from_slice(&self.case_id);
        bytes.extend_from_slice(&self.order_id);
        bytes.extend_from_slice(&self.panel_commitment);
        bytes.push(self.round);
        bytes.extend_from_slice(&self.voter_key);
        bytes.extend_from_slice(&self.ballot_commitment);
        bytes.extend_from_slice(&self.signature);
        if bytes.len() != out.len() {
            return Err(ProtocolError::WrongLength);
        }
        out.copy_from_slice(&bytes);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != DISPUTE_VOTE_COMMIT_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let mut c = 0;
        if take::<16>(bytes, &mut c) != *DISPUTE_VOTE_COMMIT_V1_TAG {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let record = Self {
            chain_genesis_hash: take(bytes, &mut c),
            pool_id: take(bytes, &mut c),
            case_id: take(bytes, &mut c),
            order_id: take(bytes, &mut c),
            panel_commitment: take(bytes, &mut c),
            round: bytes[c],
            voter_key: {
                c += 1;
                take(bytes, &mut c)
            },
            ballot_commitment: take(bytes, &mut c),
            signature: take(bytes, &mut c),
        };
        record.verify()?;
        Ok(record)
    }

    pub fn verify(&self) -> Result<(), ProtocolError> {
        self.validate_fields()?;
        let key = XOnlyPublicKey::from_slice(&self.voter_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        let sig = schnorr::Signature::from_slice(&self.signature)
            .map_err(|_| ProtocolError::InvalidSchnorrSignature)?;
        Secp256k1::verification_only()
            .verify_schnorr(&sig, &Message::from_digest(self.signing_digest()), &key)
            .map_err(|_| ProtocolError::InvalidSchnorrSignature)
    }

    fn signing_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(COMMIT_DOMAIN);
        h.update(DISPUTE_VOTE_COMMIT_V1_TAG);
        h.update(self.chain_genesis_hash);
        h.update(self.pool_id);
        h.update(self.case_id);
        h.update(self.order_id);
        h.update(self.panel_commitment);
        h.update([self.round]);
        h.update(self.voter_key);
        h.update(self.ballot_commitment);
        h.finalize().into()
    }

    fn validate_fields(&self) -> Result<(), ProtocolError> {
        if self.chain_genesis_hash == [0; 32]
            || self.pool_id == [0; 32]
            || self.case_id == [0; 32]
            || self.order_id == [0; 32]
            || self.panel_commitment == [0; 32]
            || self.round == 0
            || self.ballot_commitment == [0; 32]
        {
            return Err(ProtocolError::InvalidDisputeRecord);
        }
        XOnlyPublicKey::from_slice(&self.voter_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DisputeVoteRevealV1 {
    pub chain_genesis_hash: [u8; 32],
    pub pool_id: [u8; 32],
    pub case_id: [u8; 32],
    pub order_id: [u8; 32],
    pub panel_commitment: [u8; 32],
    pub round: u8,
    pub outcome: DisputeVoteOutcome,
    pub salt: [u8; 32],
    pub weight_micros: u32,
    pub voter_key: [u8; 32],
    pub signature: [u8; 64],
}

impl DisputeVoteRevealV1 {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        chain_genesis_hash: [u8; 32],
        pool_id: [u8; 32],
        case_id: [u8; 32],
        order_id: [u8; 32],
        panel_commitment: [u8; 32],
        round: u8,
        outcome: DisputeVoteOutcome,
        salt: [u8; 32],
        weight_micros: u32,
        secret_key: &SecretKey,
    ) -> Result<Self, ProtocolError> {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, secret_key);
        let mut record = Self {
            chain_genesis_hash,
            pool_id,
            case_id,
            order_id,
            panel_commitment,
            round,
            outcome,
            salt,
            weight_micros,
            voter_key: XOnlyPublicKey::from_keypair(&keypair).0.serialize(),
            signature: [0; 64],
        };
        record.validate_fields()?;
        record.signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(record.signing_digest()), &keypair)
            .serialize();
        Ok(record)
    }

    pub fn ballot_commitment(&self) -> Result<[u8; 32], ProtocolError> {
        self.validate_fields()?;
        let mut h = Sha256::new();
        h.update(BALLOT_DOMAIN);
        h.update(self.chain_genesis_hash);
        h.update(self.pool_id);
        h.update(self.case_id);
        h.update(self.order_id);
        h.update(self.panel_commitment);
        h.update([self.round, self.outcome as u8]);
        h.update(self.salt);
        h.update(self.weight_micros.to_be_bytes());
        h.update(self.voter_key);
        Ok(h.finalize().into())
    }

    pub fn verify_against(&self, commit: &DisputeVoteCommitV1) -> Result<(), ProtocolError> {
        self.verify()?;
        if self.chain_genesis_hash != commit.chain_genesis_hash
            || self.pool_id != commit.pool_id
            || self.case_id != commit.case_id
            || self.order_id != commit.order_id
            || self.panel_commitment != commit.panel_commitment
            || self.round != commit.round
            || self.voter_key != commit.voter_key
            || self.ballot_commitment()? != commit.ballot_commitment
        {
            return Err(ProtocolError::InvalidDisputeRecord);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; DISPUTE_VOTE_REVEAL_V1_LEN], ProtocolError> {
        self.verify()?;
        let mut out = [0; DISPUTE_VOTE_REVEAL_V1_LEN];
        let mut b = Vec::with_capacity(out.len());
        b.extend_from_slice(DISPUTE_VOTE_REVEAL_V1_TAG);
        b.extend_from_slice(&self.chain_genesis_hash);
        b.extend_from_slice(&self.pool_id);
        b.extend_from_slice(&self.case_id);
        b.extend_from_slice(&self.order_id);
        b.extend_from_slice(&self.panel_commitment);
        b.push(self.round);
        b.push(self.outcome as u8);
        b.extend_from_slice(&self.salt);
        b.extend_from_slice(&self.weight_micros.to_be_bytes());
        b.extend_from_slice(&self.voter_key);
        b.extend_from_slice(&self.signature);
        if b.len() != out.len() {
            return Err(ProtocolError::WrongLength);
        }
        out.copy_from_slice(&b);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != DISPUTE_VOTE_REVEAL_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let mut c = 0;
        if take::<16>(bytes, &mut c) != *DISPUTE_VOTE_REVEAL_V1_TAG {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let chain_genesis_hash = take(bytes, &mut c);
        let pool_id = take(bytes, &mut c);
        let case_id = take(bytes, &mut c);
        let order_id = take(bytes, &mut c);
        let panel_commitment = take(bytes, &mut c);
        let round = bytes[c];
        c += 1;
        let outcome = DisputeVoteOutcome::try_from(bytes[c])?;
        c += 1;
        let salt = take(bytes, &mut c);
        let weight_micros = u32::from_be_bytes(take(bytes, &mut c));
        let voter_key = take(bytes, &mut c);
        let signature = take(bytes, &mut c);
        let record = Self {
            chain_genesis_hash,
            pool_id,
            case_id,
            order_id,
            panel_commitment,
            round,
            outcome,
            salt,
            weight_micros,
            voter_key,
            signature,
        };
        record.verify()?;
        Ok(record)
    }

    pub fn verify(&self) -> Result<(), ProtocolError> {
        self.validate_fields()?;
        let key = XOnlyPublicKey::from_slice(&self.voter_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        let sig = schnorr::Signature::from_slice(&self.signature)
            .map_err(|_| ProtocolError::InvalidSchnorrSignature)?;
        Secp256k1::verification_only()
            .verify_schnorr(&sig, &Message::from_digest(self.signing_digest()), &key)
            .map_err(|_| ProtocolError::InvalidSchnorrSignature)
    }

    fn signing_digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(REVEAL_DOMAIN);
        h.update(DISPUTE_VOTE_REVEAL_V1_TAG);
        h.update(self.chain_genesis_hash);
        h.update(self.pool_id);
        h.update(self.case_id);
        h.update(self.order_id);
        h.update(self.panel_commitment);
        h.update([self.round]);
        h.update([self.outcome as u8]);
        h.update(self.salt);
        h.update(self.weight_micros.to_be_bytes());
        h.update(self.voter_key);
        h.finalize().into()
    }

    fn validate_fields(&self) -> Result<(), ProtocolError> {
        if self.chain_genesis_hash == [0; 32]
            || self.pool_id == [0; 32]
            || self.case_id == [0; 32]
            || self.order_id == [0; 32]
            || self.panel_commitment == [0; 32]
            || self.round == 0
            || self.salt == [0; 32]
            || self.weight_micros == 0
            || self.weight_micros > 1_000_000
        {
            return Err(ProtocolError::InvalidDisputeRecord);
        }
        XOnlyPublicKey::from_slice(&self.voter_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        Ok(())
    }
}

fn take<const N: usize>(bytes: &[u8], cursor: &mut usize) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(&bytes[*cursor..*cursor + N]);
    *cursor += N;
    out
}
