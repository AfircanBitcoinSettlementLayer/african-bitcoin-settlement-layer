//! Draft ABSL-STMT-DELAY/1: "I asked for my statement and have not got it."
//!
//! A side of a dispute that has asked its mobile-money operator or bank for
//! the statement it must file, and has not received it in time, signs this
//! record. It extends that side's evidence window in the first judging round
//! by 12 hours, once. If the statement still does not come, the side files
//! nothing and loses as before.
//!
//! What it proves: the party said, at `issued_at`, that it asked for the
//! statement at `requested_at`. It does not prove the request was made;
//! the operator's or bank's own record of the request is for the judges.

use secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey, schnorr};
use sha2::{Digest, Sha256};

use crate::{errors::ProtocolError, evidence::EvidenceParty};

pub const STATEMENT_DELAY_V1_TAG: &[u8; 16] = b"ABSL-STMT-DELAY1";
pub const STATEMENT_DELAY_V1_LEN: usize = 16 + 32 * 3 + 1 + 1 + 32 + 8 + 8;
pub const SIGNED_STATEMENT_DELAY_V1_LEN: usize = STATEMENT_DELAY_V1_LEN + 64;
const SIGN_DOMAIN: &[u8] = b"ABSL/STMT-DELAY/1/sign\0";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatementDelayV1 {
    pub chain_genesis_hash: [u8; 32],
    pub pool_id: [u8; 32],
    pub order_id: [u8; 32],
    /// The judging round. Only the first round's window can be extended.
    pub round: u8,
    pub party: EvidenceParty,
    /// The order's provider key or payer key, as `party` says. It signs.
    pub party_key: [u8; 32],
    /// When the party asked its operator or bank for the statement.
    pub requested_at: u64,
    pub issued_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedStatementDelayV1 {
    pub record: StatementDelayV1,
    pub signature: [u8; 64],
}

impl StatementDelayV1 {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.chain_genesis_hash == [0; 32]
            || self.pool_id == [0; 32]
            || self.order_id == [0; 32]
            || self.round == 0
            || self.requested_at == 0
            || self.issued_at < self.requested_at
        {
            return Err(ProtocolError::InvalidEvidence);
        }
        XOnlyPublicKey::from_slice(&self.party_key)
            .map_err(|_| ProtocolError::InvalidXOnlyPublicKey)?;
        Ok(())
    }

    pub fn encode(&self) -> Result<[u8; STATEMENT_DELAY_V1_LEN], ProtocolError> {
        self.validate()?;
        let mut out = [0; STATEMENT_DELAY_V1_LEN];
        out[..16].copy_from_slice(STATEMENT_DELAY_V1_TAG);
        out[16..48].copy_from_slice(&self.chain_genesis_hash);
        out[48..80].copy_from_slice(&self.pool_id);
        out[80..112].copy_from_slice(&self.order_id);
        out[112] = self.round;
        out[113] = self.party as u8;
        out[114..146].copy_from_slice(&self.party_key);
        out[146..154].copy_from_slice(&self.requested_at.to_be_bytes());
        out[154..162].copy_from_slice(&self.issued_at.to_be_bytes());
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != STATEMENT_DELAY_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        if &bytes[..16] != STATEMENT_DELAY_V1_TAG {
            return Err(ProtocolError::InvalidEvidence);
        }
        let field = |start: usize| -> [u8; 32] {
            bytes[start..start + 32]
                .try_into()
                .expect("bounded by the checked record length")
        };
        let number = |start: usize| {
            u64::from_be_bytes(
                bytes[start..start + 8]
                    .try_into()
                    .expect("bounded by the checked record length"),
            )
        };
        let record = Self {
            chain_genesis_hash: field(16),
            pool_id: field(48),
            order_id: field(80),
            round: bytes[112],
            party: EvidenceParty::from_byte(bytes[113]).ok_or(ProtocolError::InvalidEvidence)?,
            party_key: field(114),
            requested_at: number(146),
            issued_at: number(154),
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
}

impl SignedStatementDelayV1 {
    pub fn sign(record: StatementDelayV1, party_secret: &SecretKey) -> Result<Self, ProtocolError> {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, party_secret);
        if XOnlyPublicKey::from_keypair(&keypair).0.serialize() != record.party_key {
            return Err(ProtocolError::InvalidEvidence);
        }
        let signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(record.sign_digest()?), &keypair)
            .serialize();
        Ok(Self { record, signature })
    }

    pub fn verify(&self) -> Result<(), ProtocolError> {
        let secp = Secp256k1::verification_only();
        let key = XOnlyPublicKey::from_slice(&self.record.party_key)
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

    pub fn encode(&self) -> Result<[u8; SIGNED_STATEMENT_DELAY_V1_LEN], ProtocolError> {
        self.verify()?;
        let mut out = [0; SIGNED_STATEMENT_DELAY_V1_LEN];
        out[..STATEMENT_DELAY_V1_LEN].copy_from_slice(&self.record.encode()?);
        out[STATEMENT_DELAY_V1_LEN..].copy_from_slice(&self.signature);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != SIGNED_STATEMENT_DELAY_V1_LEN {
            return Err(ProtocolError::WrongLength);
        }
        let signed = Self {
            record: StatementDelayV1::decode(&bytes[..STATEMENT_DELAY_V1_LEN])?,
            signature: bytes[STATEMENT_DELAY_V1_LEN..]
                .try_into()
                .expect("checked fixed-width signature"),
        };
        signed.verify()?;
        Ok(signed)
    }
}
